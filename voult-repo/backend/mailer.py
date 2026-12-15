"""
Transactional email for verification and password reset.

Providers, in order of preference:
1. Resend (RESEND_API_KEY). Dedicated email service. Recommended for production.
2. Make.com webhook (MAKE_WEBHOOK_URL), event "email.send". Requires a Make scenario
   that sends the message. Make's free plan limits operations, so use Resend at volume.
3. Neither set: nothing is sent. Links are printed only when DEMO_MODE=1 (local development).

Links contain one-time tokens. They are never written to logs in production.
"""

import json
import os
import threading
import urllib.request
from typing import Dict, List

APP_URL = os.getenv("APP_URL", "http://127.0.0.1:8000").rstrip("/")
RESEND_API_KEY = os.getenv("RESEND_API_KEY", "")
MAIL_FROM = os.getenv("MAIL_FROM", "Voult Finance <onboarding@resend.dev>")
MAKE_WEBHOOK_URL = os.getenv("MAKE_WEBHOOK_URL", "")
DEMO_MODE = os.getenv("DEMO_MODE", "1") == "1"
TEST_MODE = os.getenv("VOULT_TEST_MODE", "0") == "1"

# Only filled in test mode, so tests can read the link a user would receive.
OUTBOX: List[Dict] = []

SUBJECTS = {
    "verify_email": "Confirm your Voult email",
    "reset_password": "Reset your Voult password",
}
ROUTES = {"verify_email": "verify", "reset_password": "reset"}


def _post_json(url: str, body: dict, headers: dict) -> None:
    def _send():
        try:
            req = urllib.request.Request(url, data=json.dumps(body).encode("utf-8"),
                                         headers={"Content-Type": "application/json", **headers},
                                         method="POST")
            urllib.request.urlopen(req, timeout=8).close()
        except Exception as exc:  # noqa: BLE001
            print(f"[mail] delivery request failed: {exc.__class__.__name__}")

    threading.Thread(target=_send, daemon=True).start()


def send_action(to: str, kind: str, token: str) -> None:
    link = f"{APP_URL}/#{ROUTES[kind]}={token}"
    subject = SUBJECTS[kind]
    text = (
        f"{subject}\n\n"
        f"Open this link to continue: {link}\n\n"
        "The link expires soon and works once. If you did not ask for this, ignore this email."
    )
    if TEST_MODE:
        OUTBOX.append({"to": to, "kind": kind, "token": token, "subject": subject})

    if RESEND_API_KEY:
        _post_json("https://api.resend.com/emails",
                   {"from": MAIL_FROM, "to": [to], "subject": subject, "text": text},
                   {"Authorization": f"Bearer {RESEND_API_KEY}"})
    elif MAKE_WEBHOOK_URL:
        _post_json(MAKE_WEBHOOK_URL,
                   {"event": "email.send", "to": to, "subject": subject, "body": text},
                   {})
    elif DEMO_MODE and not TEST_MODE:
        print(f"[mail, local only] {kind} for {to}: {link}")
