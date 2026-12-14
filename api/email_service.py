"""Email delivery helper supporting SMTP with a local dev-mode fallback."""

from __future__ import annotations

import os
import smtplib
from email.message import EmailMessage
from typing import Optional


def is_smtp_configured() -> bool:
    """Return True when required SMTP environment variables are present."""
    return all(
        os.getenv(var)
        for var in ("SMTP_HOST", "SMTP_PORT", "SMTP_USER", "SMTP_PASSWORD")
    )


def send_verification_email(recipient: str, name: str, code: str) -> Optional[str]:
    """Send a 6-digit verification email via SMTP, or log & return dev_code locally.

    Returns:
        The verification code string when running without SMTP (dev fallback),
        or None when the email was actually dispatched over SMTP.
    """
    subject = "Lock In — Verify your email address"
    body = (
        f"Hi {name},\n\n"
        f"Your Lock In verification code is: {code}\n\n"
        "This code expires in 15 minutes.\n"
        "If you did not request this, you can safely ignore this email.\n"
    )

    if not is_smtp_configured():
        print(f"[Lock In DEV EMAIL] To: {recipient} | Code: {code}")
        return code

    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = os.getenv("SMTP_FROM") or os.getenv("SMTP_USER")
    msg["To"] = recipient
    msg.set_content(body)

    host = os.environ["SMTP_HOST"]
    port = int(os.environ["SMTP_PORT"])
    user = os.environ["SMTP_USER"]
    password = os.environ["SMTP_PASSWORD"]

    with smtplib.SMTP(host, port, timeout=15) as server:
        server.starttls()
        server.login(user, password)
        server.send_message(msg)

    return None
