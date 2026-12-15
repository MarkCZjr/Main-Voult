"""
Voult Finance backend (v2): FastAPI + Supabase Postgres.

Money is stored as integer minor units (cents / kobo / token base units),
never floats. All balance changes go through database functions that lock
the wallet row, so a transfer either completes fully or not at all.

Blockchain: users link their own wallets by signing a one-time challenge.
Voult reads balances from public networks. It never holds private keys.

Run:   uvicorn main:app --reload --port 8000
Docs:  http://127.0.0.1:8000/docs
"""

import hashlib
import hmac
import json
import os
import re
import secrets
import threading
import urllib.request
import uuid
from datetime import datetime, timedelta, timezone
from decimal import ROUND_HALF_UP, ROUND_UP, Decimal
from pathlib import Path
from typing import Literal, Optional

import psycopg
from fastapi import Depends, FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

import chains
import mailer
import mfa
import security
from db import conn


# ----------------------------------------------------------------- settings

DEMO_MODE = os.getenv("DEMO_MODE", "1") == "1"          # test funds on; keep 0 in production
RATE = Decimal(os.getenv("NGN_PER_USD", "1500"))         # naira per 1 USD (demo rate)
DAILY_LIMIT_USD = Decimal(os.getenv("DAILY_LIMIT_USD", "5000"))
SESSION_DAYS = 7
SETTLE_SECONDS = int(os.getenv("SETTLE_SECONDS", "2"))
MAX_FAILED_LOGINS = 5
LOCK_MINUTES = 15
CHALLENGE_MINUTES = 10
MAKE_WEBHOOK_URL = os.getenv("MAKE_WEBHOOK_URL", "")
ALLOWED_ORIGINS = [o.strip() for o in os.getenv("ALLOWED_ORIGINS", "").split(",") if o.strip()]

FEE_BANK = Decimal("0.015")
FEE_WALLET = Decimal("0.01")
FEE_CONVERT = Decimal("0.02")
FEE_BILL = Decimal("0.03")

NETWORK_FEE = {"Polygon": Decimal("0.10"), "BNB Chain": Decimal("0.20"), "Ethereum": Decimal("2.00")}
BANKS = {"Access Bank": "044", "GTBank": "058", "First Bank": "011", "UBA": "033", "Zenith Bank": "057"}
BILL_PROVIDERS = {
    "airtime": ["MTN", "Airtel", "Glo", "9mobile"],
    "electricity": ["Ikeja Electric", "Eko Electric", "Abuja Electric"],
    "internet": ["Smile", "Spectranet"],
}

Asset = Literal["USDT", "USDC"]
Currency = Literal["USDT", "USDC", "NGN"]
EMAIL_PATTERN = r"^[^@\s]+@[^@\s]+\.[^@\s]+$"
CENT = Decimal("0.01")

DB_MESSAGES = {
    "INSUFFICIENT_FUNDS": "Your balance is too low. Add funds or enter a smaller amount.",
    "DAILY_LIMIT": f"This would pass your ${DAILY_LIMIT_USD:,.0f} daily limit.",
    "BAD_CURRENCY": "Unsupported currency.",
    "BAD_AMOUNT": "Amount is too small.",
    "NO_WALLET": "Your account wallet is missing. Contact support.",
}


# ----------------------------------------------------------------- helpers

def now() -> datetime:
    return datetime.now(timezone.utc)


def q(d: Decimal) -> Decimal:
    return d.quantize(CENT, rounding=ROUND_HALF_UP)


def minor(d: Decimal) -> int:
    return int(q(d) * 100)


def major(m: int) -> Decimal:
    return (Decimal(m) / 100).quantize(CENT)


def units_per(src: str, dst: str) -> Decimal:
    if src == dst or (src in ("USDT", "USDC") and dst in ("USDT", "USDC")):
        return Decimal(1)
    if src == "NGN":
        return Decimal(1) / RATE
    return RATE  # stablecoin -> NGN


def usd_minor(currency: str, amount_minor: int) -> int:
    return minor(major(amount_minor) * units_per(currency, "USDT"))


def hash_password(password: str, salt: bytes) -> str:
    return hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 200_000).hex()


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def get_balances(user_id: str) -> dict:
    with conn() as c:
        row = c.execute(
            "select usdt_minor, usdc_minor, ngn_minor from public.wallets where user_id = %s", (user_id,)
        ).fetchone()
    return {"USDT": str(major(row[0])), "USDC": str(major(row[1])), "NGN": str(major(row[2]))}


def run_transfer(user_id: str, kind: str, description: str,
                 debit_cur: str, debit_minor: int,
                 credit_cur: Optional[str], credit_minor: Optional[int],
                 fee_cur: str, fee_minor: int, status: str) -> tuple:
    """Single atomic ledger write via post_transfer(). Returns (reference, status)."""
    try:
        with conn() as c:
            row = c.execute(
                "select out_reference, out_status from public.post_transfer("
                "%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)",
                (user_id, kind, description,
                 debit_cur, debit_minor,
                 credit_cur, credit_minor,
                 fee_cur, fee_minor,
                 usd_minor(debit_cur, debit_minor), minor(DAILY_LIMIT_USD),
                 status, SETTLE_SECONDS),
            ).fetchone()
    except psycopg.errors.RaiseException as exc:
        code = (exc.diag.message_primary or str(exc)).strip()
        raise HTTPException(400, DB_MESSAGES.get(code, "The transaction could not be completed."))
    return row[0], row[1]


def settle_due() -> None:
    with conn() as c:
        c.execute("select public.settle_due_transactions()")


def notify(event: dict) -> None:
    """Send an event to the Make.com webhook in the background. Never blocks or raises."""
    if not MAKE_WEBHOOK_URL:
        return

    def _send():
        try:
            req = urllib.request.Request(
                MAKE_WEBHOOK_URL,
                data=json.dumps(event).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            urllib.request.urlopen(req, timeout=5).close()
        except Exception as exc:  # noqa: BLE001
            print(f"[notify] Make.com webhook failed: {exc}")

    threading.Thread(target=_send, daemon=True).start()


# ----------------------------------------------------------------- auth

bearer = HTTPBearer(auto_error=False)


def issue_session(user_id: str) -> str:
    token = secrets.token_urlsafe(32)
    with conn() as c:
        c.execute(
            "insert into public.sessions (token_hash, user_id, expires_at) "
            "values (%s, %s, now() + make_interval(days => %s))",
            (hash_token(token), user_id, SESSION_DAYS),
        )
    return token


def current_user(creds: Optional[HTTPAuthorizationCredentials] = Depends(bearer)) -> dict:
    if creds is None:
        raise HTTPException(401, "Log in to continue.")
    with conn() as c:
        row = c.execute(
            "select p.id, p.email, p.email_verified_at is not null, p.totp_enabled "
            "from public.sessions s join public.profiles p on p.id = s.user_id "
            "where s.token_hash = %s and s.expires_at > now()",
            (hash_token(creds.credentials),),
        ).fetchone()
    if row is None:
        raise HTTPException(401, "Your session has expired. Log in again.")
    return {"id": str(row[0]), "email": row[1], "verified": bool(row[2]), "mfa_enabled": bool(row[3])}


def require_verified(user: dict) -> None:
    if not user.get("verified"):
        raise HTTPException(403, "Verify your email before moving money or linking wallets. Check your inbox.")


# ----------------------------------------------------------------- request models

class SignupIn(BaseModel):
    email: str = Field(max_length=254, pattern=EMAIL_PATTERN)
    password: str = Field(min_length=8, max_length=128)


class LoginIn(BaseModel):
    email: str = Field(max_length=254)
    password: str = Field(min_length=1, max_length=128)


class BankIn(BaseModel):
    bank: str = Field(max_length=40)
    account_number: str = Field(pattern=r"^\d{10}$")
    asset: Asset
    amount: Decimal = Field(gt=0, le=1_000_000)


class WalletIn(BaseModel):
    network: str = Field(max_length=20)
    address: str = Field(pattern=r"^0x[0-9a-fA-F]{40}$")
    asset: Asset
    amount: Decimal = Field(gt=0, le=1_000_000)


class ConvertIn(BaseModel):
    from_currency: Currency
    to_currency: Currency
    amount: Decimal = Field(gt=0, le=1_000_000)


class BillIn(BaseModel):
    bill_type: Literal["airtime", "electricity", "internet"]
    provider: str = Field(max_length=40)
    reference: str = Field(min_length=6, max_length=13)
    amount: Decimal = Field(gt=0, le=1_000_000)   # always in naira
    pay_with: Currency


class ChallengeIn(BaseModel):
    chain: str = Field(max_length=20)
    address: str = Field(min_length=20, max_length=128)


class LinkIn(BaseModel):
    nonce: str = Field(min_length=10, max_length=64)
    signature: str = Field(min_length=20, max_length=300)


# ----------------------------------------------------------------- app

app = FastAPI(title="Voult Finance API", version="2.0.0")
security.install(app)

if ALLOWED_ORIGINS:
    app.add_middleware(
        CORSMiddleware,
        allow_origins=ALLOWED_ORIGINS,
        allow_methods=["GET", "POST", "DELETE"],
        allow_headers=["Authorization", "Content-Type"],
    )


@app.get("/api/health")
def health():
    return {"status": "ok"}


@app.get("/api/config")
def config():
    return {
        "ngn_per_usd": str(RATE),
        "daily_limit_usd": str(DAILY_LIMIT_USD),
        "fees": {"bank": str(FEE_BANK), "wallet": str(FEE_WALLET),
                 "convert": str(FEE_CONVERT), "bill": str(FEE_BILL)},
        "networks": {k: str(v) for k, v in NETWORK_FEE.items()},
        "banks": list(BANKS),
        "bills": BILL_PROVIDERS,
        "demo_mode": DEMO_MODE,
    }


@app.get("/api/chains")
def list_chains():
    return {"chains": chains.public_info()}


# ----- accounts

def new_token() -> tuple:
    raw = secrets.token_urlsafe(32)
    return raw, hash_token(raw)


def create_action_token(user_id: str, purpose: str, minutes: int) -> str:
    raw, digest = new_token()
    with conn() as c:
        c.execute(
            "insert into public.auth_tokens (token_hash, user_id, purpose, expires_at) "
            "values (%s, %s, %s, now() + make_interval(mins => %s))",
            (digest, user_id, purpose, minutes),
        )
    return raw


def send_verification(user_id: str, email: str) -> None:
    mailer.send_action(email, "verify_email", create_action_token(user_id, "verify_email", 24 * 60))


class EmailIn(BaseModel):
    email: str = Field(max_length=254)


class TokenIn(BaseModel):
    token: str = Field(min_length=20, max_length=128)


class ResetIn(BaseModel):
    token: str = Field(min_length=20, max_length=128)
    password: str = Field(min_length=8, max_length=128)


class MfaLoginIn(BaseModel):
    mfa_token: str = Field(min_length=20, max_length=128)
    code: str = Field(min_length=6, max_length=6)


class CodeIn(BaseModel):
    code: str = Field(min_length=6, max_length=6)


def hash_new_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    return f"{salt.hex()}${hash_password(password, salt)}"


@app.post("/api/auth/signup")
def signup(body: SignupIn):
    email = body.email.strip().lower()
    try:
        with conn() as c:
            row = c.execute(
                "insert into public.profiles (email, password_hash) values (%s, %s) returning id",
                (email, hash_new_password(body.password)),
            ).fetchone()
    except psycopg.errors.UniqueViolation:
        raise HTTPException(409, "An account with this email already exists. Log in instead.")
    uid = str(row[0])
    send_verification(uid, email)
    return {"token": issue_session(uid), "user": {"id": uid, "email": email, "verified": False}}


@app.post("/api/auth/login")
def login(body: LoginIn):
    email = body.email.strip().lower()
    with conn() as c:
        row = c.execute(
            "select id, email, password_hash, locked_until, totp_enabled "
            "from public.profiles where email = %s", (email,),
        ).fetchone()
    if row is None:
        hash_password(body.password, secrets.token_bytes(16))  # equalise timing with real accounts
        raise HTTPException(401, "Email or password is incorrect.")

    uid, em, stored, locked_until, totp_on = row
    if locked_until is not None and locked_until > now():
        raise HTTPException(429, f"Too many failed attempts. Try again in {LOCK_MINUTES} minutes.")

    salt_hex, digest = stored.split("$", 1)
    ok = hmac.compare_digest(hash_password(body.password, bytes.fromhex(salt_hex)), digest)
    with conn() as c:
        if ok:
            c.execute("update public.profiles set failed_logins = 0, locked_until = null where id = %s", (uid,))
        else:
            c.execute(
                "update public.profiles set failed_logins = failed_logins + 1, "
                "locked_until = case when failed_logins + 1 >= %s "
                "then now() + make_interval(mins => %s) else locked_until end "
                "where id = %s",
                (MAX_FAILED_LOGINS, LOCK_MINUTES, uid),
            )
    if not ok:
        raise HTTPException(401, "Email or password is incorrect.")

    if totp_on:
        raw, challenge_digest = new_token()
        with conn() as c:
            c.execute(
                "insert into public.mfa_challenges (token_hash, user_id, expires_at) "
                "values (%s, %s, now() + make_interval(mins => 5))",
                (challenge_digest, uid),
            )
        return {"mfa_required": True, "mfa_token": raw}
    return {"token": issue_session(str(uid)), "user": {"id": str(uid), "email": em}}


@app.post("/api/auth/mfa")
def mfa_login(body: MfaLoginIn):
    """Second sign-in step. Each challenge allows 5 code attempts, then it expires."""
    digest = hash_token(body.mfa_token)
    with conn() as c:
        row = c.execute(
            "update public.mfa_challenges set attempts = attempts + 1 "
            "where token_hash = %s and used = false and expires_at > now() "
            "returning user_id, attempts",
            (digest,),
        ).fetchone()
    if row is None or row[1] > 5:
        raise HTTPException(401, "This sign-in step has expired. Log in again.")
    uid = row[0]
    with conn() as c:
        prof = c.execute("select email, totp_secret, totp_last_step from public.profiles where id = %s",
                         (uid,)).fetchone()
    step = mfa.verify_code(mfa.decrypt_secret(prof[1]), body.code, prof[2])
    if step is None:
        raise HTTPException(401, "That code is not valid.")
    with conn() as c:
        c.execute("update public.mfa_challenges set used = true where token_hash = %s", (digest,))
        c.execute("update public.profiles set totp_last_step = %s where id = %s", (step, uid))
    return {"token": issue_session(str(uid)), "user": {"id": str(uid), "email": prof[0]}}


@app.post("/api/auth/logout")
def logout(creds: Optional[HTTPAuthorizationCredentials] = Depends(bearer)):
    if creds is not None:
        with conn() as c:
            c.execute("delete from public.sessions where token_hash = %s", (hash_token(creds.credentials),))
    return {"ok": True}


@app.post("/api/auth/verify")
def verify_email(body: TokenIn):
    with conn() as c:
        row = c.execute(
            "update public.auth_tokens set used = true "
            "where token_hash = %s and purpose = 'verify_email' and used = false and expires_at > now() "
            "returning user_id",
            (hash_token(body.token),),
        ).fetchone()
        if row is None:
            raise HTTPException(400, "This link is invalid or has expired.")
        c.execute("update public.profiles set email_verified_at = coalesce(email_verified_at, now()) where id = %s",
                  (row[0],))
    return {"ok": True}


@app.post("/api/auth/resend-verification")
def resend_verification(user: dict = Depends(current_user)):
    if not user["verified"]:
        send_verification(user["id"], user["email"])
    return {"ok": True}


@app.post("/api/auth/forgot")
def forgot_password(body: EmailIn):
    """Always returns the same answer, so it cannot be used to discover which emails have accounts."""
    email = body.email.strip().lower()
    with conn() as c:
        row = c.execute("select id from public.profiles where email = %s", (email,)).fetchone()
    if row is not None:
        mailer.send_action(email, "reset_password", create_action_token(str(row[0]), "reset_password", 30))
    return {"ok": True, "message": "If an account exists for that email, a reset link is on its way."}


@app.post("/api/auth/reset")
def reset_password(body: ResetIn):
    with conn() as c:
        row = c.execute(
            "update public.auth_tokens set used = true "
            "where token_hash = %s and purpose = 'reset_password' and used = false and expires_at > now() "
            "returning user_id",
            (hash_token(body.token),),
        ).fetchone()
        if row is None:
            raise HTTPException(400, "This reset link is invalid or has expired.")
        uid = row[0]
        c.execute(
            "update public.profiles set password_hash = %s, failed_logins = 0, locked_until = null, "
            "email_verified_at = coalesce(email_verified_at, now()) where id = %s",
            (hash_new_password(body.password), uid),
        )
        c.execute("delete from public.sessions where user_id = %s", (uid,))  # sign out everywhere
    return {"ok": True}


@app.post("/api/mfa/setup")
def mfa_setup(user: dict = Depends(current_user)):
    with conn() as c:
        row = c.execute("select totp_enabled from public.profiles where id = %s", (user["id"],)).fetchone()
    if row[0]:
        raise HTTPException(409, "Two-factor sign-in is already on.")
    secret = mfa.new_secret()
    try:
        blob = mfa.encrypt_secret(secret)
    except mfa.MFAConfigError as exc:
        raise HTTPException(503, str(exc))
    with conn() as c:
        c.execute("update public.profiles set totp_secret = %s where id = %s", (blob, user["id"]))
    return {"secret": secret, "otpauth_uri": mfa.provisioning_uri(secret, user["email"])}


@app.post("/api/mfa/enable")
def mfa_enable(body: CodeIn, user: dict = Depends(current_user)):
    with conn() as c:
        row = c.execute("select totp_secret, totp_enabled from public.profiles where id = %s", (user["id"],)).fetchone()
    if row[0] is None:
        raise HTTPException(400, "Start two-factor setup first.")
    if row[1]:
        raise HTTPException(409, "Two-factor sign-in is already on.")
    step = mfa.verify_code(mfa.decrypt_secret(row[0]), body.code, None)
    if step is None:
        raise HTTPException(400, "That code is not valid.")
    with conn() as c:
        c.execute("update public.profiles set totp_enabled = true, totp_last_step = %s where id = %s",
                  (step, user["id"]))
    return {"ok": True}


@app.post("/api/mfa/disable")
def mfa_disable(body: CodeIn, user: dict = Depends(current_user)):
    with conn() as c:
        row = c.execute("select totp_secret, totp_enabled, totp_last_step from public.profiles where id = %s",
                        (user["id"],)).fetchone()
    if not row[1]:
        raise HTTPException(400, "Two-factor sign-in is not on.")
    step = mfa.verify_code(mfa.decrypt_secret(row[0]), body.code, row[2])
    if step is None:
        raise HTTPException(400, "That code is not valid.")
    with conn() as c:
        c.execute("update public.profiles set totp_enabled = false, totp_secret = null, totp_last_step = null "
                  "where id = %s", (user["id"],))
    return {"ok": True}


@app.get("/api/me")
def me(user: dict = Depends(current_user)):
    settle_due()
    return {"user": user, "balances": get_balances(user["id"])}


@app.post("/api/demo/fund")
def demo_fund(user: dict = Depends(current_user)):
    require_verified(user)
    if not DEMO_MODE:
        raise HTTPException(403, "Test funds are turned off.")
    with conn() as c:
        c.execute("select public.credit_test_funds(%s, %s, %s, %s)",
                  (user["id"], minor(Decimal(250)), minor(Decimal(250)), minor(Decimal(100000))))
    return {"balances": get_balances(user["id"])}


# ----- ledger transfers (internal balances)

@app.post("/api/transfers/bank")
def bank_transfer(body: BankIn, user: dict = Depends(current_user)):
    require_verified(user)
    if body.bank not in BANKS:
        raise HTTPException(400, "Choose a supported bank.")
    amount = q(body.amount)
    fee = q(amount * FEE_BANK)
    naira = q((amount - fee) * RATE)
    desc = f"Bank transfer to {body.bank} ****{body.account_number[-4:]}: ₦{naira:,.2f}"
    ref, status = run_transfer(user["id"], "bank", desc,
                               body.asset, minor(amount), None, None,
                               body.asset, minor(fee), "processing")
    notify({"event": "transaction.created", "kind": "bank", "reference": ref,
            "user_id": user["id"], "amount": str(amount), "currency": body.asset})
    return {"reference": ref, "status": status, "fee": str(fee), "naira_payout": str(naira)}


@app.post("/api/transfers/wallet")
def wallet_transfer(body: WalletIn, user: dict = Depends(current_user)):
    require_verified(user)
    if body.network not in NETWORK_FEE:
        raise HTTPException(400, "Choose a supported network.")
    amount = q(body.amount)
    fee = q(amount * FEE_WALLET) + NETWORK_FEE[body.network]
    if amount <= fee:
        raise HTTPException(400, f"The amount must be more than the fees ({fee} {body.asset}).")
    received = q(amount - fee)
    desc = f"Send on {body.network} to {body.address[:6]}...{body.address[-4:]}: {received} {body.asset}"
    ref, status = run_transfer(user["id"], "wallet", desc,
                               body.asset, minor(amount), None, None,
                               body.asset, minor(fee), "processing")
    notify({"event": "transaction.created", "kind": "wallet", "reference": ref,
            "user_id": user["id"], "amount": str(amount), "currency": body.asset})
    return {"reference": ref, "status": status, "fee": str(fee), "received": str(received)}


@app.post("/api/conversions")
def convert(body: ConvertIn, user: dict = Depends(current_user)):
    require_verified(user)
    if body.from_currency == body.to_currency:
        raise HTTPException(400, "Choose two different currencies.")
    amount = q(body.amount)
    gross = q(amount * units_per(body.from_currency, body.to_currency))
    fee = q(gross * FEE_CONVERT)
    received = q(gross - fee)
    ref, status = run_transfer(user["id"], "convert",
                               f"Convert {body.from_currency} to {body.to_currency}",
                               body.from_currency, minor(amount),
                               body.to_currency, minor(received),
                               body.to_currency, minor(fee), "completed")
    notify({"event": "transaction.created", "kind": "convert", "reference": ref,
            "user_id": user["id"], "amount": str(amount), "currency": body.from_currency})
    return {"reference": ref, "status": status, "received": str(received), "fee": str(fee)}


@app.post("/api/bills")
def pay_bill(body: BillIn, user: dict = Depends(current_user)):
    require_verified(user)
    if body.provider not in BILL_PROVIDERS[body.bill_type]:
        raise HTTPException(400, f"Choose a supported {body.bill_type} provider.")
    if body.bill_type == "airtime":
        valid = re.fullmatch(r"0\d{10}", body.reference)
        message = "Phone numbers have 11 digits and start with 0."
    else:
        valid = re.fullmatch(r"\d{6,13}", body.reference)
        message = "Enter a valid meter or account number (6 to 13 digits)."
    if not valid:
        raise HTTPException(400, message)

    bill = q(body.amount)
    if bill < 100:
        raise HTTPException(400, "The minimum bill is ₦100.")
    fee = q(bill * FEE_BILL)
    total_ngn = bill + fee
    if body.pay_with == "NGN":
        debit_cur, debit_amt = "NGN", total_ngn
    else:
        debit_cur = body.pay_with
        debit_amt = (total_ngn / RATE).quantize(CENT, rounding=ROUND_UP)  # round up, never underpay

    desc = f"{body.provider} {body.bill_type} for {body.reference}: ₦{bill:,.2f}"
    ref, status = run_transfer(user["id"], "bill", desc,
                               debit_cur, minor(debit_amt), None, None,
                               "NGN", minor(fee), "processing")
    notify({"event": "transaction.created", "kind": "bill", "reference": ref,
            "user_id": user["id"], "amount": str(bill), "currency": "NGN"})
    return {"reference": ref, "status": status, "total_naira": str(total_ngn), "fee": str(fee)}


@app.get("/api/transactions")
def list_transactions(limit: int = 50, user: dict = Depends(current_user)):
    limit = max(1, min(limit, 200))
    settle_due()
    with conn() as c:
        rows = c.execute(
            "select reference, kind, description, status, debit_currency, debit_minor, "
            "credit_currency, credit_minor, fee_currency, fee_minor, created_at "
            "from public.transactions where user_id = %s order by created_at desc limit %s",
            (user["id"], limit),
        ).fetchall()
    out = []
    for r in rows:
        out.append({
            "reference": r[0], "kind": r[1], "description": r[2], "status": r[3],
            "debit": {"currency": r[4], "amount": str(major(r[5]))},
            "credit": ({"currency": r[6], "amount": str(major(r[7]))} if r[6] else None),
            "fee": {"currency": r[8], "amount": str(major(r[9]))},
            "created_at": r[10].isoformat(),
        })
    return {"transactions": out}


# ----- blockchain wallets (non-custodial)

@app.post("/api/wallets/challenge")
def wallet_challenge(body: ChallengeIn, user: dict = Depends(current_user)):
    """Step 1 of linking: returns a one-time message the user must sign in their wallet."""
    require_verified(user)
    if body.chain not in chains.CHAINS:
        raise HTTPException(400, "Unsupported network.")
    if body.chain not in chains.LINKABLE:
        raise HTTPException(400, f"{chains.CHAINS[body.chain]['name']} wallets are coming soon.")
    if not chains.validate_address(body.chain, body.address):
        raise HTTPException(400, "That address is not valid for this network.")

    address = chains.normalize_address(body.chain, body.address)
    nonce = secrets.token_urlsafe(16)
    expires = now() + timedelta(minutes=CHALLENGE_MINUTES)
    message = (
        "Sign in to Voult to link this wallet.\n"
        f"Network: {chains.CHAINS[body.chain]['name']}\n"
        f"Address: {address}\n"
        f"Nonce: {nonce}\n"
        f"Expires: {expires.strftime('%Y-%m-%dT%H:%M:%SZ')}"
    )
    with conn() as c:
        linked_elsewhere = c.execute(
            "select user_id from public.external_wallets where chain = %s and address = %s",
            (body.chain, address),
        ).fetchone()
        if linked_elsewhere is not None:
            raise HTTPException(409, "This wallet is already linked to a Voult account.")
        c.execute(
            "insert into public.wallet_challenges (nonce, user_id, chain, address, message, expires_at) "
            "values (%s, %s, %s, %s, %s, %s)",
            (nonce, user["id"], body.chain, address, message, expires),
        )
    return {"nonce": nonce, "message": message, "expires_at": expires.isoformat()}


@app.post("/api/wallets/link")
def wallet_link(body: LinkIn, user: dict = Depends(current_user)):
    """Step 2: verify the signature against the stored message, then link the wallet."""
    require_verified(user)
    with conn() as c:
        # Mark used first, atomically, so a challenge can never be replayed or raced.
        row = c.execute(
            "update public.wallet_challenges set used = true "
            "where nonce = %s and user_id = %s and used = false and expires_at > now() "
            "returning chain, address, message",
            (body.nonce, user["id"]),
        ).fetchone()
    if row is None:
        raise HTTPException(400, "This signing request has expired or was already used. Start again.")

    chain, address, message = row
    if not chains.verify_ownership(chain, address, message, body.signature):
        raise HTTPException(400, "The signature does not match this wallet. Nothing was linked.")

    try:
        with conn() as c:
            new_row = c.execute(
                "insert into public.external_wallets (user_id, chain, address) values (%s, %s, %s) returning id",
                (user["id"], chain, address),
            ).fetchone()
    except psycopg.errors.UniqueViolation:
        raise HTTPException(409, "This wallet is already linked to a Voult account.")
    return {"wallet": {"id": str(new_row[0]), "chain": chain, "address": address}}


@app.get("/api/wallets")
def list_wallets(user: dict = Depends(current_user)):
    """Linked wallets with live on-chain balances. A network outage shows per wallet, not as a failed page."""
    with conn() as c:
        rows = c.execute(
            "select id, chain, address from public.external_wallets where user_id = %s order by linked_at",
            (user["id"],),
        ).fetchall()
    result = []
    for wid, chain, address in rows:
        item = {"id": str(wid), "chain": chain, "symbol": chains.CHAINS[chain]["symbol"], "address": address}
        try:
            item["balance"] = str(chains.read_balance(chain, address))
        except chains.ChainError as exc:
            item["balance"] = None
            item["error"] = str(exc)
        result.append(item)
    return {"wallets": result}


@app.delete("/api/wallets/{wallet_id}")
def unlink_wallet(wallet_id: str, user: dict = Depends(current_user)):
    try:
        uuid.UUID(wallet_id)
    except ValueError:
        raise HTTPException(404, "Wallet not found.")
    with conn() as c:
        c.execute("delete from public.external_wallets where id = %s and user_id = %s",
                  (wallet_id, user["id"]))
    return {"ok": True}


# Serve the website from the same server (must be mounted last).
STATIC_DIR = Path(__file__).resolve().parent.parent / "static"
if STATIC_DIR.is_dir():
    app.mount("/", StaticFiles(directory=str(STATIC_DIR), html=True), name="site")
