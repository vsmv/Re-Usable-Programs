import os, re, sys, unittest
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from auth_module import (AuthConfig, AuthService, detect_email_provider,
                         ZERO_COST_TABLE, smtp_mailer, zoho_api_mailer, SMTP_PRESETS)

DOMAINS = [("u@gmail.com", "gmail"), ("u@googlemail.com", "gmail"),
           ("u@zoho.com", "zoho"), ("u@zoho.in", "zoho"),
           ("u@outlook.com", "outlook"), ("u@hotmail.com", "outlook"),
           ("u@live.in", "outlook"), ("u@yahoo.com", "yahoo"),
           ("u@yahoo.in", "yahoo"), ("u@ymail.com", "yahoo"),
           ("u@company.example", "generic"), ("u@company.co.in", "generic")]


class ProviderDetection(unittest.TestCase):
    def test_detection_and_zero_cost(self):
        for email, provider in DOMAINS:
            info = detect_email_provider(email)
            self.assertEqual(info.provider, provider, email)
            gmail = provider == "gmail"
            # Finalised: Gmail = Gmail+OTP/OIDC, no password provision;
            # individual non-Gmail = email+passcode with forgot/change.
            self.assertEqual(info.otp_login, gmail)
            self.assertEqual(info.password_login, not gmail)
            self.assertEqual(info.password_change_allowed, not gmail)
            self.assertEqual(info.forgot_otp, not gmail)
            self.assertTrue(info.email_verification_otp)
            self.assertEqual(info.cost_inr, 0)
            self.assertEqual(info.google_oidc, provider == "gmail")
        self.assertTrue(all(c == 0 for _, _, c in ZERO_COST_TABLE))
        self.assertEqual({r[0] for r in ZERO_COST_TABLE},
                         {"Gmail", "Zoho", "Outlook", "Yahoo", "Any/company domain"})


class OtpForgotAllProviders(unittest.TestCase):
    def test_verification_otp_password_login_and_forgot_otp_each_provider(self):
        for email, provider in DOMAINS:
            mail = []
            cfg = AuthConfig(app_id="myapp", base_url="https://example.com")
            svc = AuthService(cfg, mailer=lambda e, s, b: mail.append((e, s, b)))
            if provider == "gmail":
                # Gmail + OTP login, same ID on re-login, no password provision
                svc.request_gmail_otp(email)
                code = re.search(r"[Cc]ode: (\d{6})", mail[-1][2]).group(1)
                s = svc.verify_gmail_otp(email, code)
                uid = svc.session_user(s)["id"]
                svc.request_gmail_otp(email)
                code = re.search(r"[Cc]ode: (\d{6})", mail[-1][2]).group(1)
                self.assertEqual(svc.session_user(svc.verify_gmail_otp(email, code))["id"], uid)
                with self.assertRaises(Exception): svc.register(email, "correct-horse-1")
                continue
            svc.register(email, "correct-horse-1")
            code = re.search(r"[Cc]ode: (\d{6})", mail[-1][2]).group(1)
            self.assertTrue(svc.verify_email_otp(email, code))  # one-time verification
            with self.assertRaises(Exception): svc.request_otp(email)  # OTP login disabled
            self.assertIsNotNone(svc.session_user(svc.login(email, "correct-horse-1")))
            svc.request_reset_otp(email)
            code = re.search(r"[Cc]ode: (\d{6})", mail[-1][2]).group(1)
            svc.reset_password(svc.verify_reset_otp(email, code), "reset-pass-1234")
            svc.login(email, "reset-pass-1234")


class ZeroCostMailers(unittest.TestCase):
    def test_smtp_mailer_injected_no_secret_in_code(self):
        sent = {}

        class FakeSMTP:
            def __init__(self, host, port, timeout=None):
                sent["host"], sent["port"] = host, port
            def __enter__(self): return self
            def __exit__(self, *a): pass
            def starttls(self): sent["tls"] = True
            def login(self, u, p): sent["login"] = (u, bool(p))
            def send_message(self, m): sent["to"] = m["To"]

        os.environ["TEST_SMTP_PW"] = "dummy-not-a-real-secret"
        try:
            send = smtp_mailer(**SMTP_PRESETS["zoho"], username="support@example.com",
                               password_env="TEST_SMTP_PW", from_addr="support@example.com",
                               smtp_factory=FakeSMTP)
            send("u@yahoo.com", "code", "code: 123456")
        finally:
            del os.environ["TEST_SMTP_PW"]
        self.assertEqual((sent["host"], sent["port"], sent["to"]),
                         ("smtp.zoho.in", 587, "u@yahoo.com"))
        self.assertTrue(sent["tls"] and sent["login"][1])
        self.assertEqual(set(SMTP_PRESETS), {"zoho", "gmail", "outlook", "yahoo"})

    def test_zoho_api_mailer_injected(self):
        calls = []
        os.environ["TEST_ZOHO_TOKEN"] = "dummy"
        try:
            send = zoho_api_mailer(account_id="123", from_addr="support@example.com",
                                   token_env="TEST_ZOHO_TOKEN",
                                   http_post=lambda u, h, j: calls.append((u, h, j)))
            send("u@outlook.com", "code", "code: 123456")
        finally:
            del os.environ["TEST_ZOHO_TOKEN"]
        self.assertIn("/accounts/123/messages", calls[0][0])
        self.assertEqual(calls[0][2]["toAddress"], "u@outlook.com")


if __name__ == "__main__":
    unittest.main()
