"""Zero-cost email-provider support: Gmail / Zoho / Outlook / Yahoo / any domain.

Gmail login is Gmail + OTP (manual code to the Gmail mailbox, accurately
labelled, not Google OAuth) or Google OIDC; Gmail accounts have NO local
password provision. Individual non-Gmail accounts use email + passcode with
one-time verification OTP and forgot/change. The app sends a
6-digit code / reset link to the mailbox through its OWN mailer (existing
SMTP mailbox or Zoho Mail API already owned), and the user reads it in
Gmail/Zoho/Outlook/Yahoo/any inbox. Receiving mail costs the user and us zero-cost.
Gmail additionally gets Google OIDC login (free). No paid OTP/SMS/email
service, no new signup, no per-message fee in this module.
"""
from __future__ import annotations
from dataclasses import dataclass

_PROVIDER_DOMAINS = {
    "gmail": {"gmail.com", "googlemail.com"},
    "outlook": {"outlook.com", "outlook.in", "hotmail.com", "hotmail.in",
                "live.com", "live.in", "msn.com"},
    "yahoo": {"yahoo.com", "yahoo.in", "yahoo.co.in", "ymail.com",
              "rocketmail.com"},
    "zoho": {"zoho.com", "zoho.in", "zohomail.com", "zohomail.in"},
}
_DOMAIN_TO_PROVIDER = {d: p for p, ds in _PROVIDER_DOMAINS.items() for d in ds}


@dataclass(frozen=True)
class ProviderInfo:
    provider: str            # gmail|zoho|outlook|yahoo|generic
    domain: str
    otp_login: bool = False  # Gmail only: Gmail + OTP is the login (manual OTP)
    password_login: bool = True  # individual non-Gmail email + passcode
    password_change_allowed: bool = True  # Gmail/OIDC accounts: False, no provision
    email_verification_otp: bool = True  # one-time at registration, any provider
    forgot_otp: bool = True  # reset OTP to mailbox, password accounts
    forgot_link: bool = True
    google_oidc: bool = False  # only Gmail/Google accounts
    cost_inr: int = 0          # zero incremental cost, all providers
    note: str = ""


def detect_email_provider(email: str) -> ProviderInfo:
    """Classify by domain; custom/company domains (incl. Zoho-hosted) = generic,
    which has identical OTP/forgot support at zero-cost."""
    domain = email.strip().lower().rsplit("@", 1)[-1] if "@" in email else ""
    provider = _DOMAIN_TO_PROVIDER.get(domain, "generic")
    notes = {
        "gmail": "Login with Gmail + OTP (same Gmail, same user ID, no password to set/change) or Google OIDC; no local password provision.",
        "zoho": "One-time verification + forgot OTP/link to Zoho mailbox; password login; send via own Zoho/SMTP mailer.",
        "outlook": "One-time verification + forgot OTP/link to Outlook mailbox; password login; no Microsoft signup needed.",
        "yahoo": "One-time verification + forgot OTP/link to Yahoo mailbox; password login; no Yahoo signup needed.",
        "generic": "One-time verification + forgot OTP/link to mailbox (company/custom domain incl. Zoho-hosted); password login.",
    }
    gmail = provider == "gmail"
    return ProviderInfo(provider=provider, domain=domain,
                        otp_login=gmail, password_login=not gmail,
                        password_change_allowed=not gmail,
                        forgot_otp=not gmail, forgot_link=not gmail,
                        google_oidc=gmail, note=notes[provider])


# Cost table (also in README): every route zero-cost incremental.
ZERO_COST_TABLE = (
    ("Gmail", "Gmail + OTP login (no password provision) or Google OIDC", 0),
    ("Zoho", "Verification/forgot OTP to mailbox, sent via own Zoho/SMTP", 0),
    ("Outlook", "Verification/forgot OTP to mailbox", 0),
    ("Yahoo", "Verification/forgot OTP to mailbox", 0),
    ("Any/company domain", "Verification/forgot OTP to mailbox", 0),
)
