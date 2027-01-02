"""Finalised login contract: Gmail+OTP no-password-provision, individual
email/passcode, admin /admin. Coverage: happy, authz, boundary, error states."""
import json, os, re, sys, unittest
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from auth_module import AuthConfig, AuthService, AuthError, make_wsgi_app, openapi_spec
from auth_module.ui import login_ui_spec, account_actions


class Clock:
    def __init__(self): self.t = 1_800_000_000.0
    def __call__(self): return self.t


def make(**kw):
    mail, clock = [], Clock()
    cfg = AuthConfig(app_id="myapp", base_url="https://example.com",
                     user_id_prefix="USR", **kw)
    svc = AuthService(cfg, mailer=lambda e, s, b: mail.append((e, s, b)), clock=clock)
    return svc, mail, clock


def gmail_login(svc, mail, email=" Guest@Gmail.com ", name="Guest User"):
    svc.request_gmail_otp(email, display_name=name)
    code = re.search(r"code: (\d{6})", mail[-1][2]).group(1)
    return svc.verify_gmail_otp(email.strip().lower(), code)


class GmailOtpContract(unittest.TestCase):
    def test_same_gmail_same_id_no_duplicate_hash_none(self):
        svc, mail, _ = make()
        s1 = gmail_login(svc, mail)
        u1 = svc.session_user(s1)
        svc.logout(s1)
        s2 = gmail_login(svc, mail, email="guest@gmail.com")
        u2 = svc.session_user(s2)
        self.assertEqual(u1["id"], u2["id"])                 # same backend ID
        self.assertTrue(u1["id"].startswith("USR-"))         # configurable prefix
        self.assertNotRegex(u1["id"], r"^USR-\d+$")          # non-sequential suffix
        self.assertEqual(len(svc.store.all("users")), 1)     # no duplicate
        self.assertIsNone(u2["password_hash"])               # hash untouched/NULL
        pub = svc.public_user(u2)
        self.assertEqual(pub["login_method"], "gmail_otp")
        self.assertFalse(pub["passcode_required"])
        self.assertFalse(pub["password_change_allowed"])
        self.assertTrue(pub["same_gmail_login"])
        self.assertEqual(pub["role"], "user")

    def test_no_password_provision_ui_or_backend(self):
        svc, mail, _ = make()
        s = gmail_login(svc, mail)
        u = svc.session_user(s)
        actions = account_actions(svc.public_user(u))
        self.assertNotIn("change_password", actions)
        self.assertNotIn("set_password", actions)
        for fn in (lambda: svc.change_password(s, "x", "brand-new-pass-99"),
                   lambda: svc.set_password(s, "brand-new-pass-99")):
            with self.assertRaises(AuthError) as c: fn()
            self.assertEqual(c.exception.status, 403)
        # forgot/reset: enumeration-safe generic, but NO mail, NO grant, hash stays None
        mail.clear()
        self.assertEqual(svc.forgot_password("guest@gmail.com"),
                         svc.forgot_password("ghost@example.com"))
        self.assertEqual(svc.request_reset_otp("guest@gmail.com"),
                         svc.request_reset_otp("ghost@example.com"))
        self.assertEqual(mail, [])
        # passcode login locked for gmail_otp even with any password
        with self.assertRaises(AuthError) as c:
            svc.login("guest@gmail.com", "any-password-123")
        self.assertEqual(c.exception.status, 403)
        self.assertIsNone(svc.session_user(s)["password_hash"])

    def test_gmail_password_registration_rejected_and_non_gmail_otp_rejected(self):
        svc, mail, _ = make()
        with self.assertRaises(AuthError) as c:
            svc.register("guest@gmail.com", "correct-horse-1")
        self.assertEqual(c.exception.status, 400)
        with self.assertRaises(AuthError):
            svc.request_gmail_otp("guest@example.com")
        self.assertEqual(mail, [])

    def test_gmail_otp_expiry_attempts_rate_limit_single_use(self):
        svc, mail, clock = make()
        svc.request_gmail_otp("guest@gmail.com")
        code = re.search(r"code: (\d{6})", mail[-1][2]).group(1)
        bad = "000000" if code != "000000" else "111111"
        for _ in range(6):
            with self.assertRaises(AuthError): svc.verify_gmail_otp("guest@gmail.com", bad)
        with self.assertRaises(AuthError): svc.verify_gmail_otp("guest@gmail.com", code)
        for _ in range(5): svc.request_gmail_otp("guest@gmail.com")
        self.assertLessEqual(len(mail), 4)  # 3/hour cap incl. first
        clock.t += 3601
        svc.request_gmail_otp("guest@gmail.com")
        code2 = re.search(r"code: (\d{6})", mail[-1][2]).group(1)
        clock.t += 601
        with self.assertRaises(AuthError): svc.verify_gmail_otp("guest@gmail.com", code2)


class IndividualAndAdmin(unittest.TestCase):
    def test_individual_retains_set_login_change_forgot(self):
        svc, mail, _ = make()
        svc.register("person@example.com", "correct-horse-1")
        code = re.search(r"code: (\d{6})", mail[-1][2]).group(1)
        svc.verify_email_otp("person@example.com", code)
        s = svc.login("person@example.com", "correct-horse-1")
        pub = svc.public_user(svc.session_user(s))
        self.assertEqual(pub["login_method"], "password")
        self.assertTrue(pub["passcode_required"] and pub["password_change_allowed"])
        self.assertIn("change_password", account_actions(pub))
        svc.change_password(s, "correct-horse-1", "brand-new-pass-99")
        svc.request_reset_otp("person@example.com")
        code = re.search(r"code: (\d{6})", mail[-1][2]).group(1)
        svc.reset_password(svc.verify_reset_otp("person@example.com", code),
                           "reset-pass-1234")
        svc.login("person@example.com", "reset-pass-1234")

    def test_admin_entry_post_only_role_and_lockout(self):
        svc, mail, _ = make()
        admin = svc.create_admin("admin", "admin@example.com", "owner-strong-1234")
        self.assertEqual(svc.public_user(admin)["role"], "admin")
        s = svc.admin_login("admin", "owner-strong-1234")
        self.assertEqual(svc.require_role(s, "admin")["id"], admin["id"])
        # regular user cannot use admin login / role gate
        svc.register("person@example.com", "correct-horse-1")
        code = re.search(r"code: (\d{6})", mail[-1][2]).group(1)
        svc.verify_email_otp("person@example.com", code)
        with self.assertRaises(AuthError):
            svc.admin_login("person@example.com", "correct-horse-1")
        us = svc.login("person@example.com", "correct-horse-1")
        with self.assertRaises(AuthError) as c: svc.require_role(us, "admin")
        self.assertEqual(c.exception.status, 403)
        for _ in range(8):
            with self.assertRaises(AuthError): svc.admin_login("admin", "wrong-password")
        with self.assertRaises(AuthError) as c:
            svc.admin_login("admin", "owner-strong-1234")
        self.assertEqual(c.exception.status, 429)


class UiSpecAndHttp(unittest.TestCase):
    def test_ui_spec_labels_fields_no_sender_no_gmail_password(self):
        svc, _, _ = make()
        spec = login_ui_spec(svc.cfg)
        blob = json.dumps(spec).lower()
        self.assertIn("gmail + otp", blob)                    # accurate label
        self.assertNotIn("continue with gmail", blob)         # not fake OAuth
        self.assertNotIn("otp sender", blob)                  # backend sender hidden
        self.assertEqual(spec["admin_entry_path"], "/admin")
        forms = {f["id"]: f for f in spec["forms"]}
        self.assertTrue(all(f["method"] == "POST" for f in forms.values()))
        gmail_fields = {f["name"]: f for f in forms["gmail_otp"]["fields"]}
        self.assertNotIn("password", gmail_fields)
        self.assertEqual(gmail_fields["gmail_otp_code"]["autocomplete"], "one-time-code")
        self.assertEqual(gmail_fields["gmail_otp_code"]["inputmode"], "numeric")
        login_fields = {f["name"]: f for f in forms["password_login"]["fields"]}
        self.assertEqual(login_fields["login_password"]["type"], "password")
        self.assertEqual(login_fields["login_password"]["autocomplete"], "current-password")
        admin_fields = {f["name"]: f for f in forms["admin_login"]["fields"]}
        self.assertEqual(admin_fields["admin_password"]["type"], "password")
        # distinct names per form: saved-login fill cannot overwrite across forms
        names = [f["name"] for form in forms.values() for f in form["fields"]]
        self.assertEqual(len(names), len(set(names)))

    def test_http_gmail_contract_and_credential_query_rejected(self):
        svc, mail, _ = make(); app = make_wsgi_app(svc)
        def call(method, path, body=None, cookie="", csrf=""):
            import io
            env = {"REQUEST_METHOD": method, "PATH_INFO": path.split("?")[0],
                   "QUERY_STRING": path.split("?", 1)[1] if "?" in path else "",
                   "CONTENT_LENGTH": str(len(json.dumps(body or {}))),
                   "wsgi.input": io.BytesIO(json.dumps(body or {}).encode()),
                   "HTTP_COOKIE": cookie, "HTTP_X_CSRF_TOKEN": csrf}
            out = {}
            def sr(status, headers): out["status"] = int(status.split()[0]); out["headers"] = dict(headers)
            out["body"] = json.loads(b"".join(app(env, sr)) or b"{}"); return out
        r = call("POST", "/auth/gmail/request", {"email": "guest@gmail.com", "name": "Guest"})
        self.assertEqual(r["status"], 200)
        code = re.search(r"code: (\d{6})", mail[-1][2]).group(1)
        r = call("POST", "/auth/gmail/verify", {"email": "guest@gmail.com", "code": code})
        self.assertEqual(r["status"], 200)
        self.assertEqual(r["body"]["user"]["login_method"], "gmail_otp")
        self.assertFalse(r["body"]["user"]["password_change_allowed"])
        cookie = r["headers"]["Set-Cookie"].split(";")[0]
        me = call("GET", "/auth/me", cookie=cookie)
        self.assertFalse(me["body"]["user"]["passcode_required"])
        self.assertNotIn("change_password", me["body"]["account_actions"])
        # credentials in URL query are rejected, never accepted/logged
        self.assertEqual(call("POST", "/auth/admin/login?password=x",
                              {"identifier": "admin", "password": "x"})["status"], 400)
        self.assertEqual(call("GET", "/admin")["status"], 200)
        spec = openapi_spec(svc.cfg)
        for p in ["/auth/gmail/request", "/auth/gmail/verify", "/auth/admin/login", "/admin"]:
            self.assertIn(p, spec["paths"])


class AuditRegressions(unittest.TestCase):
    def test_gmail_aliases_one_mailbox_one_id(self):
        svc, mail, clock = make()
        ids = set()
        for alias in ["guest@gmail.com", "guest+tag@gmail.com",
                      "g.u.e.s.t@gmail.com", "guest@googlemail.com"]:
            clock.t += 3601  # shared 3/hour mailbox rate limit is intended
            ids.add(svc.session_user(gmail_login(svc, mail, email=alias))["id"])
        self.assertEqual(len(ids), 1)
        self.assertEqual(len(svc.store.all("users")), 1)

    def test_disabled_modes_enforced_backend(self):
        svc, mail, _ = make(google_oidc_enabled=False,
                            google_client_id="cid", google_redirect_uri="https://example.com/cb")
        with self.assertRaises(AuthError): svc.google_start("/")
        svc2, mail2, _ = make()
        svc2.register("person@example.com", "correct-horse-1")
        code = re.search(r"code: (\d{6})", mail2[-1][2]).group(1)
        svc2.verify_email_otp("person@example.com", code)
        object.__setattr__(svc2.cfg, "password_login_enabled", False)
        with self.assertRaises(AuthError): svc2.login("person@example.com", "correct-horse-1")

    def test_link_google_overwrite_blocked_and_forgot_rate_limited(self):
        svc, mail, _ = make()
        svc.register("a@example.com", "correct-horse-1")
        code = re.search(r"code: (\d{6})", mail[-1][2]).group(1)
        svc.verify_email_otp("a@example.com", code)
        sa = svc.login("a@example.com", "correct-horse-1")
        claims = {"iss": "https://accounts.google.com", "sub": "s1",
                  "email": "a@example.com", "email_verified": True}
        svc.link_google(sa, claims)
        svc.register("b@example.com", "correct-horse-1")
        code = re.search(r"code: (\d{6})", mail[-1][2]).group(1)
        svc.verify_email_otp("b@example.com", code)
        sb = svc.login("b@example.com", "correct-horse-1")
        with self.assertRaises(AuthError):
            svc.link_google(sb, {**claims, "email": "b@example.com"})
        mail.clear()
        for _ in range(10): svc.forgot_password("a@example.com")
        self.assertLessEqual(len(mail), 3)

    def test_legacy_otp_refuses_password_account_and_http_type_guard(self):
        svc, mail, _ = make(otp_login_enabled=True)
        svc.register("person@example.com", "correct-horse-1")
        code = re.search(r"code: (\d{6})", mail[-1][2]).group(1)
        svc.verify_email_otp("person@example.com", code)
        svc.request_otp("person@example.com")
        code = re.search(r"Code: (\d{6})", mail[-1][2]).group(1)
        with self.assertRaises(AuthError): svc.verify_otp("person@example.com", code)
        app = make_wsgi_app(svc)
        import io
        body = json.dumps({"email": 123}).encode()
        env = {"REQUEST_METHOD": "POST", "PATH_INFO": "/auth/gmail/request",
               "QUERY_STRING": "", "CONTENT_LENGTH": str(len(body)),
               "wsgi.input": io.BytesIO(body), "HTTP_COOKIE": "", "HTTP_X_CSRF_TOKEN": ""}
        out = {}
        def sr(status, headers): out["status"] = int(status.split()[0])
        payload = json.loads(b"".join(app(env, sr)))
        self.assertEqual(out["status"], 400)
        # OIDC callback code/state exempt from credential-query guard
        env.update({"REQUEST_METHOD": "GET", "PATH_INFO": "/auth/google/callback",
                    "QUERY_STRING": "code=abc&state=xyz", "CONTENT_LENGTH": "0",
                    "wsgi.input": io.BytesIO(b"")})
        payload = json.loads(b"".join(app(env, sr)) or b"{}")
        self.assertNotIn("never in the URL", payload.get("error", ""))


class ReauditRegressions(unittest.TestCase):
    def test_legacy_alias_record_same_id_no_duplicate(self):
        svc, mail, clock = make()
        legacy = {"id": "USR-LEGACY1", "email": "g.u.e.s.t+tag@googlemail.com",
                  "password_hash": None, "email_verified": True, "created": clock.t}
        svc.store.put("users", legacy["id"], legacy)
        svc.store.put("email_index", legacy["email"], {"id": legacy["id"]})
        s = gmail_login(svc, mail, email="guest@gmail.com")
        self.assertEqual(svc.session_user(s)["id"], "USR-LEGACY1")
        self.assertEqual(len(svc.store.all("users")), 1)
        self.assertEqual(svc.public_user(svc.session_user(s))["login_method"], "gmail_otp")

    def test_concurrent_register_one_user(self):
        import threading
        svc, mail, _ = make()
        results = []
        def reg():
            try: svc.register("person@example.com", "correct-horse-1"); results.append("ok")
            except AuthError: results.append("err")
        threads = [threading.Thread(target=reg) for _ in range(8)]
        [th.start() for th in threads]; [th.join() for th in threads]
        self.assertEqual(results.count("ok"), 1)
        self.assertEqual(len(svc.store.all("users")), 1)

    def test_invalid_gmail_shapes_rejected(self):
        svc, mail, _ = make()
        for bad in ["@gmail.com", "a@@gmail.com", "a b@gmail.com",
                    "...@gmail.com", "+tag@gmail.com"]:
            with self.assertRaises(AuthError): svc.request_gmail_otp(bad)
        self.assertEqual(mail, [])

    def test_credential_query_case_and_token_variants(self):
        svc, mail, _ = make(); app = make_wsgi_app(svc)
        import io
        for qs in ["Password=x", "PASSWORD=x", "token=x", "reset_token=x", "session=x"]:
            env = {"REQUEST_METHOD": "POST", "PATH_INFO": "/auth/login",
                   "QUERY_STRING": qs, "CONTENT_LENGTH": "2",
                   "wsgi.input": io.BytesIO(b"{}"), "HTTP_COOKIE": "", "HTTP_X_CSRF_TOKEN": ""}
            out = {}
            def sr(status, headers): out["status"] = int(status.split()[0])
            b"".join(app(env, sr))
            self.assertEqual(out["status"], 400, qs)


class Round3Regressions(unittest.TestCase):
    def test_parallel_lockout_and_admin_per_account(self):
        import threading
        svc, mail, _ = make()
        svc.create_admin("admin", "admin@example.com", "owner-strong-1234")
        def bad():
            try: svc.admin_login("admin", "wrong-password")
            except AuthError: pass
        threads = [threading.Thread(target=bad) for _ in range(16)]
        [th.start() for th in threads]; [th.join() for th in threads]
        for fn in (lambda: svc.admin_login("admin", "owner-strong-1234"),
                   lambda: svc.admin_login("admin@example.com", "owner-strong-1234"),
                   lambda: svc.login("admin@example.com", "owner-strong-1234")):
            with self.assertRaises(AuthError) as c: fn()
            self.assertEqual(c.exception.status, 429)

    def test_disabled_admin_and_legacy_gmail_bypass_blocked(self):
        svc, mail, _ = make(admin_login_enabled=False)
        object.__setattr__(svc.cfg, "admin_login_enabled", True)
        svc.create_admin("admin", "admin@example.com", "owner-strong-1234")
        object.__setattr__(svc.cfg, "admin_login_enabled", False)
        with self.assertRaises(AuthError): svc.login("admin@example.com", "owner-strong-1234")
        svc2, mail2, _ = make(gmail_otp_enabled=False, otp_login_enabled=True)
        with self.assertRaises(AuthError): svc2.request_otp("guest@gmail.com")
        self.assertEqual(mail2, [])

    def test_query_allowlist_and_negative_length(self):
        svc, mail, _ = make(); app = make_wsgi_app(svc)
        import io
        def call(qs, length="2"):
            env = {"REQUEST_METHOD": "POST", "PATH_INFO": "/auth/login",
                   "QUERY_STRING": qs, "CONTENT_LENGTH": length,
                   "wsgi.input": io.BytesIO(b"{}"), "HTTP_COOKIE": "", "HTTP_X_CSRF_TOKEN": ""}
            out = {}
            def sr(status, headers): out["status"] = int(status.split()[0])
            b"".join(app(env, sr)); return out["status"]
        for qs in ["pwd=x", "access_token=x", "otp_code=x", "password[]=x",
                   "x=1;password=y", "next=/dashboard"]:
            self.assertEqual(call(qs), 400, qs)
        self.assertEqual(call("", length="-1"), 400)

    def test_concurrent_create_admin_one(self):
        import threading
        svc, mail, _ = make(); results = []
        def create(i):
            try:
                svc.create_admin("admin", f"admin{i}@example.com", "owner-strong-1234")
                results.append("ok")
            except AuthError: results.append("err")
        threads = [threading.Thread(target=create, args=(i,)) for i in range(8)]
        [th.start() for th in threads]; [th.join() for th in threads]
        self.assertEqual(results.count("ok"), 1)


class GoogleOidcApiMode(unittest.TestCase):
    """Google OIDC API mode evidence: real RS256 ID token, HTTP start/callback,
    contract fields, no local password provision. Transport mocked (no live
    Google call in tests); live Google callback remains host-verified."""
    @classmethod
    def setUpClass(cls):
        import subprocess, tempfile
        d = tempfile.mkdtemp(); cls.key = os.path.join(d, "k.pem")
        subprocess.run(["openssl", "genrsa", "-out", cls.key, "2048"],
                       capture_output=True, check=True)
        out = subprocess.run(["openssl", "rsa", "-in", cls.key, "-modulus", "-noout"],
                             capture_output=True, text=True).stdout
        cls.n = int(out.strip().split("=", 1)[1], 16)

    def test_oidc_http_callback_contract_no_password_provision(self):
        import io, subprocess
        from auth_module.crypto import b64u
        svc, mail, clock = make(google_client_id="cid.apps.googleusercontent.com",
                                google_redirect_uri="https://example.com/auth/google/callback",
                                allowed_redirect_paths=("/", "/dashboard"))
        app = make_wsgi_app(svc)
        def call(method, path, body=None, cookie="", csrf=""):
            env = {"REQUEST_METHOD": method, "PATH_INFO": path.split("?")[0],
                   "QUERY_STRING": path.split("?", 1)[1] if "?" in path else "",
                   "CONTENT_LENGTH": str(len(json.dumps(body or {}))),
                   "wsgi.input": io.BytesIO(json.dumps(body or {}).encode()),
                   "HTTP_COOKIE": cookie, "HTTP_X_CSRF_TOKEN": csrf}
            out = {}
            def sr(status, headers): out["status"] = int(status.split()[0]); out["headers"] = dict(headers)
            raw = b"".join(app(env, sr))
            out["body"] = json.loads(raw) if raw else {}
            return out
        r = call("GET", "/auth/google/start?next=/dashboard")
        self.assertEqual(r["status"], 302)
        loc = r["headers"]["Location"]
        self.assertIn("code_challenge_method=S256", loc)
        state = re.search(r"state=([\w\-]+)", loc).group(1)
        nonce = re.search(r"nonce=([\w\-]+)", loc).group(1)
        claims = {"iss": "https://accounts.google.com",
                  "aud": "cid.apps.googleusercontent.com", "sub": "google-sub-9",
                  "email": "guest@gmail.com", "email_verified": True,
                  "name": "Guest User", "exp": clock.t + 3600, "iat": clock.t,
                  "nonce": nonce}
        inp = f"{b64u(json.dumps({'alg':'RS256','kid':'k1'}).encode())}.{b64u(json.dumps(claims).encode())}"
        sig = subprocess.run(["openssl", "dgst", "-sha256", "-sign", self.key],
                             input=inp.encode(), capture_output=True, check=True).stdout
        idtok = f"{inp}.{b64u(sig)}"
        svc.http_post = lambda u, d: {"id_token": idtok}
        svc.http_get = lambda u: {"keys": [{"kid": "k1",
            "n": b64u(self.n.to_bytes(256, "big")), "e": b64u((65537).to_bytes(3, "big"))}]}
        r = call("GET", f"/auth/google/callback?code=authcode&state={state}")
        self.assertEqual(r["status"], 302)
        self.assertEqual(r["headers"]["Location"], "/dashboard")
        cookie = r["headers"]["Set-Cookie"].split(";")[0]
        me = call("GET", "/auth/me", cookie=cookie)
        user = me["body"]["user"]
        self.assertEqual(user["login_method"], "google_oidc")
        self.assertFalse(user["passcode_required"])
        self.assertFalse(user["password_change_allowed"])
        self.assertFalse(user["same_gmail_login"])
        self.assertNotIn("change_password", me["body"]["account_actions"])
        # no local password provision via API, passcode login locked, forgot no mail
        r = call("POST", "/auth/change-password",
                 {"current": "x", "new": "brand-new-pass-99"},
                 cookie=cookie, csrf=me["body"]["csrf"])
        self.assertEqual(r["status"], 403)
        with self.assertRaises(AuthError) as c:
            svc.login("guest@gmail.com", "any-password-123")
        self.assertEqual(c.exception.status, 403)
        mail.clear(); svc.forgot_password("guest@gmail.com")
        self.assertEqual(mail, [])
        self.assertIsNone(svc.store.all("users")[0]["password_hash"])


class SettingsTrace(unittest.TestCase):
    """Standing rule: changing a setting traces data+action flow everywhere:
    config -> service enforcement -> HTTP API -> UI spec -> OpenAPI -> docs."""
    def test_mode_toggles_propagate_ui_openapi_service(self):
        svc, mail, _ = make(gmail_otp_enabled=False, password_login_enabled=False,
                            google_oidc_enabled=False, admin_login_enabled=False)
        spec = login_ui_spec(svc.cfg)
        self.assertEqual(spec["forms"], [])
        self.assertIsNone(spec["admin_entry_path"])
        self.assertIsNone(spec["google_oidc"])
        paths = openapi_spec(svc.cfg)["paths"]
        for gone in ["/auth/gmail/request", "/auth/login", "/auth/register",
                     "/auth/admin/login", "/admin", "/auth/google/start",
                     "/auth/otp/request", "/auth/change-password"]:
            self.assertNotIn(gone, paths)
        for fn in (lambda: svc.request_gmail_otp("guest@gmail.com"),
                   lambda: svc.login("person@example.com", "correct-horse-1"),
                   lambda: svc.admin_login("admin", "owner-strong-1234"),
                   lambda: svc.google_start("/")):
            with self.assertRaises(AuthError): fn()

    def test_custom_admin_path_prefix_cookie_propagate(self):
        svc, mail, _ = make(admin_entry_path="/staff-entry", cookie_name="myapp_session")
        self.assertEqual(login_ui_spec(svc.cfg)["admin_entry_path"], "/staff-entry")
        self.assertIn("/staff-entry", openapi_spec(svc.cfg)["paths"])
        app = make_wsgi_app(svc)
        import io
        env = {"REQUEST_METHOD": "GET", "PATH_INFO": "/staff-entry", "QUERY_STRING": "",
               "CONTENT_LENGTH": "0", "wsgi.input": io.BytesIO(b""),
               "HTTP_COOKIE": "", "HTTP_X_CSRF_TOKEN": ""}
        out = {}
        def sr(status, headers): out["status"] = int(status.split()[0])
        b"".join(app(env, sr)); self.assertEqual(out["status"], 200)
        s = gmail_login(svc, mail)
        self.assertTrue(svc.session_user(s)["id"].startswith("USR-"))


class Round4Regressions(unittest.TestCase):
    def test_slow_store_rate_cap_and_reset_single_use_atomic(self):
        import threading, time
        from auth_module import MemoryStore
        class SlowStore(MemoryStore):
            def get(self, coll, key):
                time.sleep(0.02); return super().get(coll, key)
        mail = []
        cfg = AuthConfig(app_id="myapp", base_url="https://example.com", user_id_prefix="USR")
        svc = AuthService(cfg, store=SlowStore(),
                          mailer=lambda e, s, b: mail.append((e, s, b)))
        threads = [threading.Thread(target=svc.request_gmail_otp,
                                     args=("guest@gmail.com",)) for _ in range(10)]
        [th.start() for th in threads]; [th.join() for th in threads]
        self.assertLessEqual(len(mail), 3)
        svc.register("person@example.com", "correct-horse-1")
        code = re.search(r"code: (\d{6})", mail[-1][2]).group(1)
        svc.verify_email_otp("person@example.com", code)
        svc.forgot_password("person@example.com")
        tok = re.search(r"token=([\w\-]+)", mail[-1][2]).group(1)
        results = []
        def redeem():
            try: svc.reset_password(tok, "brand-new-pass-1"); results.append("ok")
            except AuthError: results.append("err")
        threads = [threading.Thread(target=redeem) for _ in range(4)]
        [th.start() for th in threads]; [th.join() for th in threads]
        self.assertEqual(results.count("ok"), 1)

    def test_admin_disabled_revokes_session_and_provision(self):
        svc, mail, _ = make()
        svc.create_admin("admin", "admin@example.com", "owner-strong-1234")
        s = svc.admin_login("admin", "owner-strong-1234")
        object.__setattr__(svc.cfg, "admin_login_enabled", False)
        self.assertIsNone(svc.session_user(s))
        with self.assertRaises(AuthError): svc.require_role(s, "admin")
        mail.clear(); svc.forgot_password("admin@example.com")
        self.assertEqual(mail, [])

    def test_legacy_verify_gmail_disabled_gate(self):
        svc, mail, _ = make(otp_login_enabled=True)
        svc.request_otp("guest@gmail.com")
        code = re.search(r"Code: (\d{6})", mail[-1][2]).group(1)
        object.__setattr__(svc.cfg, "gmail_otp_enabled", False)
        with self.assertRaises(AuthError): svc.verify_otp("guest@gmail.com", code)


class Round5Regressions(unittest.TestCase):
    def test_gmail_registration_rejected_even_gmail_otp_off(self):
        for kw in [dict(gmail_otp_enabled=False), dict(gmail_domains=()),
                   dict(gmail_domains=("Gmail.com",))]:
            svc, mail, _ = make(**kw)
            with self.assertRaises(AuthError):
                svc.register("guest@gmail.com", "correct-horse-1")
            self.assertEqual(svc.store.all("users"), [])

    def test_admin_disabled_reset_cannot_redeem(self):
        svc, mail, _ = make()
        svc.create_admin("admin", "admin@example.com", "owner-strong-1234")
        svc.forgot_password("admin@example.com")
        tok = re.search(r"token=([\w\-]+)", mail[-1][2]).group(1)
        svc.request_reset_otp("admin@example.com")
        code = re.search(r"code: (\d{6})", mail[-1][2]).group(1)
        object.__setattr__(svc.cfg, "admin_login_enabled", False)
        with self.assertRaises(AuthError): svc.verify_reset_otp("admin@example.com", code)
        with self.assertRaises(AuthError): svc.reset_password(tok, "brand-new-pass-1")

    def test_concurrent_change_password_one_wins(self):
        import threading
        svc, mail, _ = make()
        svc.register("person@example.com", "correct-horse-1")
        code = re.search(r"code: (\d{6})", mail[-1][2]).group(1)
        svc.verify_email_otp("person@example.com", code)
        s = svc.login("person@example.com", "correct-horse-1")
        results = []
        def change(pw):
            try: svc.change_password(s, "correct-horse-1", pw); results.append("ok")
            except AuthError: results.append("err")
        threads = [threading.Thread(target=change, args=(f"brand-new-pass-{i}",))
                   for i in range(4)]
        [th.start() for th in threads]; [th.join() for th in threads]
        self.assertEqual(results.count("ok"), 1)


if __name__ == "__main__":
    unittest.main()
