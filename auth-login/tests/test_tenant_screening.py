"""Tenant screening configurable off; admin always screened."""
import unittest
from auth_module.config import AuthConfig
from auth_module.service import AuthService, AuthError

def svc(**kw):
    return AuthService(AuthConfig(app_id="t", base_url="https://example.com",
        min_password_len=8, require_email_verification=False, **kw))

class TenantScreening(unittest.TestCase):
    def test_guest_screening_off_common_ok_min_kept(self):
        s = svc(guest_password_screening_enabled=False)
        s.register("tenant@live.in", "password")
        with self.assertRaises(AuthError):
            s.register("other@live.in", "short12")
    def test_guest_screening_default_on(self):
        with self.assertRaises(AuthError):
            svc().register("tenant@live.in", "password123")
    def test_admin_always_screened(self):
        s = svc(guest_password_screening_enabled=False)
        with self.assertRaises(AuthError):
            s.create_admin("admin", "boss@live.in", "password123")

if __name__ == "__main__":
    unittest.main()
