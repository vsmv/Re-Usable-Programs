"""Zero-cost mailer factories: reuse a mailbox you already own.

No paid email/OTP service. Secrets are env-var NAMES only; values live in
host env / Secure Vault, never in code, config or chat.
"""
from __future__ import annotations
import os, smtplib
from email.message import EmailMessage


def smtp_mailer(*, host: str, port: int, username: str, password_env: str,
                from_addr: str, use_tls: bool = True, smtp_factory=None):
    """Mailer over an existing SMTP mailbox (Zoho/Gmail/Outlook/Yahoo/company),
    within that mailbox's own sending limits — zero-cost incremental.
    smtp_factory injectable for tests."""
    factory = smtp_factory or smtplib.SMTP

    def send(to: str, subject: str, body: str) -> None:
        msg = EmailMessage()
        msg["From"], msg["To"], msg["Subject"] = from_addr, to, subject
        msg.set_content(body)
        with factory(host, port, timeout=20) as s:
            if use_tls:
                s.starttls()
            password = os.environ.get(password_env, "")
            if username and password:
                s.login(username, password)
            s.send_message(msg)
    return send


# Common zero-cost SMTP presets (existing mailbox; app password where required).
SMTP_PRESETS = {
    "zoho": dict(host="smtp.zoho.in", port=587),
    "gmail": dict(host="smtp.gmail.com", port=587),
    "outlook": dict(host="smtp.office365.com", port=587),
    "yahoo": dict(host="smtp.mail.yahoo.com", port=587),
}


def zoho_api_mailer(*, account_id: str, from_addr: str, token_env: str,
                    http_post, api_base: str = "https://mail.zoho.in/api"):
    """Mailer via Zoho Mail API using the already-owned Zoho mailbox (zero-cost).
    http_post(url, headers, json_dict) injected by host; token from env name."""
    def send(to: str, subject: str, body: str) -> None:
        token = os.environ.get(token_env, "")
        if not token:
            raise RuntimeError(f"missing env {token_env}")
        http_post(f"{api_base}/accounts/{account_id}/messages",
                  {"Authorization": f"Zoho-oauthtoken {token}",
                   "Content-Type": "application/json"},
                  {"fromAddress": from_addr, "toAddress": to,
                   "subject": subject, "content": body})
    return send
