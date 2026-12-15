"""
API tests against a real Postgres database.

Set VOULT_TEST_DATABASE_URL to a database whose name contains "test".
The suite drops and recreates the public schema in that database, so it
refuses to run against anything else (for example your production project).
Network balance lookups are replaced with fixed values.
"""

import os
import time
from decimal import Decimal
from pathlib import Path
from urllib.parse import urlparse

import base58
import psycopg
import pytest
from eth_account import Account
from eth_account.messages import encode_defunct
from nacl.signing import SigningKey

URL = os.environ.get("VOULT_TEST_DATABASE_URL", "")
pytestmark = pytest.mark.skipif(not URL, reason="set VOULT_TEST_DATABASE_URL to run API tests")

if URL:
    db_name = urlparse(URL).path.lstrip("/").lower()
    assert "test" in db_name, "refusing to reset a database whose name does not contain 'test'"
    os.environ["DATABASE_URL"] = URL
    os.environ["SETTLE_SECONDS"] = "1"
    os.environ["DEMO_MODE"] = "1"
    os.environ["AUTH_RATE_PER_MIN"] = "100000"  # real limits are tested in test_security.py
    os.environ["VOULT_TEST_MODE"] = "1"       # record outgoing emails so tests can read the links
    os.environ["TOTP_ENC_KEY"] = __import__("base64").b64encode(os.urandom(32)).decode()
    sql_dir = Path(__file__).resolve().parent.parent / "sql"
    with psycopg.connect(URL, autocommit=True) as c:
        c.execute("drop schema public cascade; create schema public;")
        # Supabase provides these roles automatically; a plain Postgres server does not.
        c.execute("""
            do $$ begin
              if not exists (select 1 from pg_roles where rolname = 'anon') then create role anon nologin; end if;
              if not exists (select 1 from pg_roles where rolname = 'authenticated') then create role authenticated nologin; end if;
              if not exists (select 1 from pg_roles where rolname = 'service_role') then create role service_role nologin bypassrls; end if;
            end $$;
        """)
        for f in sorted(sql_dir.glob("*.sql")):
            c.execute(f.read_text())

from fastapi.testclient import TestClient  # noqa: E402
import chains  # noqa: E402
from main import app  # noqa: E402

client = TestClient(app)


def auth(token: str) -> dict:
    return {"Authorization": f"Bearer {token}"}


def verify_email_for(email: str) -> None:
    """Read the verification link a user would receive, and use it."""
    import mailer
    email = email.lower()
    links = [m for m in mailer.OUTBOX if m["to"] == email and m["kind"] == "verify_email"]
    client.post("/api/auth/verify", json={"token": links[-1]["token"]})


def signup(email: str):
    r = client.post("/api/auth/signup", json={"email": email, "password": "password123"})
    if r.status_code == 200:
        verify_email_for(email)
    return r


def funded_token(email: str) -> str:
    token = signup(email).json()["token"]
    client.post("/api/demo/fund", headers=auth(token))
    return token


def balances(token: str) -> dict:
    return client.get("/api/me", headers=auth(token)).json()["balances"]


# ---------------------------------------------------------------- accounts

def test_signup_and_duplicate_email():
    assert signup("one@voult.test").status_code == 200
    assert signup("one@voult.test").status_code == 409


def test_signup_email_is_case_insensitive():
    signup("Mixed.Case@voult.test")
    assert signup("mixed.case@voult.test").status_code == 409


def test_login_rejects_wrong_password_and_accepts_right_one():
    signup("two@voult.test")
    bad = client.post("/api/auth/login", json={"email": "two@voult.test", "password": "wrongpass1"})
    good = client.post("/api/auth/login", json={"email": "two@voult.test", "password": "password123"})
    assert bad.status_code == 401
    assert good.status_code == 200 and "token" in good.json()


def test_account_locks_after_five_failures_even_with_right_password():
    signup("lock@voult.test")
    for _ in range(5):
        assert client.post("/api/auth/login", json={"email": "lock@voult.test", "password": "wrongpass1"}).status_code == 401
    locked = client.post("/api/auth/login", json={"email": "lock@voult.test", "password": "password123"})
    assert locked.status_code == 429


def test_protected_routes_need_a_token():
    assert client.get("/api/me").status_code == 401


def test_logout_invalidates_token():
    token = signup("eleven@voult.test").json()["token"]
    assert client.post("/api/auth/logout", headers=auth(token)).status_code == 200
    assert client.get("/api/me", headers=auth(token)).status_code == 401


# ---------------------------------------------------------------- ledger

def test_bank_transfer_reduces_balance():
    token = funded_token("three@voult.test")
    r = client.post("/api/transfers/bank", headers=auth(token), json={
        "bank": "GTBank", "account_number": "0123456789", "asset": "USDT", "amount": "100",
    })
    assert r.status_code == 200
    assert balances(token)["USDT"] == "150.00"


def test_insufficient_balance_is_refused_and_balance_untouched():
    token = signup("four@voult.test").json()["token"]
    r = client.post("/api/transfers/bank", headers=auth(token), json={
        "bank": "GTBank", "account_number": "0123456789", "asset": "USDT", "amount": "10",
    })
    assert r.status_code == 400
    assert "too low" in r.json()["detail"]
    assert balances(token)["USDT"] == "0.00"


def test_convert_usdt_to_naira_applies_rate_and_fee():
    token = funded_token("five@voult.test")
    r = client.post("/api/conversions", headers=auth(token), json={
        "from_currency": "USDT", "to_currency": "NGN", "amount": "100",
    })
    assert r.status_code == 200
    assert balances(token)["NGN"] == "247000.00"  # 100,000 demo naira + (150,000 less 2%)


def test_wallet_send_deducts_fee_and_rejects_bad_address():
    token = funded_token("seven@voult.test")
    bad = client.post("/api/transfers/wallet", headers=auth(token), json={
        "network": "Polygon", "address": "0x123", "asset": "USDC", "amount": "10",
    })
    assert bad.status_code == 422
    ok = client.post("/api/transfers/wallet", headers=auth(token), json={
        "network": "Polygon", "address": "0x" + "ab" * 20, "asset": "USDC", "amount": "10",
    })
    assert ok.status_code == 200
    assert balances(token)["USDC"] == "240.00"


def test_bill_rejects_invalid_airtime_number():
    token = signup("six@voult.test").json()["token"]
    r = client.post("/api/bills", headers=auth(token), json={
        "bill_type": "airtime", "provider": "MTN", "reference": "12345678901",
        "amount": 500, "pay_with": "NGN",
    })
    assert r.status_code == 400


def test_bill_paid_from_naira_balance():
    token = funded_token("eight@voult.test")
    r = client.post("/api/bills", headers=auth(token), json={
        "bill_type": "airtime", "provider": "MTN", "reference": "08012345678",
        "amount": 500, "pay_with": "NGN",
    })
    assert r.status_code == 200
    assert balances(token)["NGN"] == "99485.00"  # 500 + 3% fee


def test_daily_limit_blocks_large_transfer():
    token = funded_token("nine@voult.test")
    r = client.post("/api/transfers/bank", headers=auth(token), json={
        "bank": "UBA", "account_number": "0123456789", "asset": "USDT", "amount": "6000",
    })
    assert r.status_code == 400
    assert "daily limit" in r.json()["detail"]


def test_transactions_list_shows_completed_after_settlement():
    token = funded_token("ten@voult.test")
    client.post("/api/transfers/bank", headers=auth(token), json={
        "bank": "UBA", "account_number": "0123456789", "asset": "USDT", "amount": "10",
    })
    time.sleep(1.2)
    txs = client.get("/api/transactions", headers=auth(token)).json()["transactions"]
    assert txs[0]["status"] == "completed"
    assert txs[0]["reference"].startswith("VLT-")


def test_second_debit_beyond_balance_is_refused():
    token = funded_token("race@voult.test")  # 250 USDT
    results = [client.post("/api/transfers/bank", headers=auth(token), json={
        "bank": "UBA", "account_number": "0123456789", "asset": "USDT", "amount": "200",
    }).status_code for _ in range(2)]
    assert sorted(results) == [200, 400]
    assert balances(token)["USDT"] == "50.00"


# ---------------------------------------------------------------- blockchain wallets

def test_chain_list_includes_bitcoin_and_solana():
    keys = {c["key"] for c in client.get("/api/chains").json()["chains"]}
    assert {"bitcoin", "ethereum", "solana", "polygon", "base"} <= keys


def test_link_evm_wallet_with_valid_signature_and_show_balance(monkeypatch):
    monkeypatch.setattr(chains, "read_balance", lambda chain, address: Decimal("1.5"))
    token = signup("evm@voult.test").json()["token"]
    acct = Account.create()

    ch = client.post("/api/wallets/challenge", headers=auth(token),
                     json={"chain": "ethereum", "address": acct.address}).json()
    signed = Account.sign_message(encode_defunct(text=ch["message"]), private_key=acct.key)
    link = client.post("/api/wallets/link", headers=auth(token),
                       json={"nonce": ch["nonce"], "signature": signed.signature.hex()})
    assert link.status_code == 200

    wallets = client.get("/api/wallets", headers=auth(token)).json()["wallets"]
    assert len(wallets) == 1
    assert wallets[0]["balance"] == "1.5" and wallets[0]["symbol"] == "ETH"


def test_challenge_cannot_be_replayed(monkeypatch):
    monkeypatch.setattr(chains, "read_balance", lambda chain, address: Decimal("0"))
    token = signup("replay@voult.test").json()["token"]
    acct = Account.create()
    ch = client.post("/api/wallets/challenge", headers=auth(token),
                     json={"chain": "ethereum", "address": acct.address}).json()
    sig = Account.sign_message(encode_defunct(text=ch["message"]), private_key=acct.key).signature.hex()
    assert client.post("/api/wallets/link", headers=auth(token), json={"nonce": ch["nonce"], "signature": sig}).status_code == 200
    again = client.post("/api/wallets/link", headers=auth(token), json={"nonce": ch["nonce"], "signature": sig})
    assert again.status_code == 400


def test_wrong_signature_links_nothing_and_burns_the_challenge():
    token = signup("forge@voult.test").json()["token"]
    owner = Account.create()
    attacker = Account.create()
    ch = client.post("/api/wallets/challenge", headers=auth(token),
                     json={"chain": "ethereum", "address": owner.address}).json()
    forged = Account.sign_message(encode_defunct(text=ch["message"]), private_key=attacker.key).signature.hex()
    r = client.post("/api/wallets/link", headers=auth(token), json={"nonce": ch["nonce"], "signature": forged})
    assert r.status_code == 400
    assert client.get("/api/wallets", headers=auth(token)).json()["wallets"] == []


def test_wallet_already_linked_to_another_user_is_refused(monkeypatch):
    monkeypatch.setattr(chains, "read_balance", lambda chain, address: Decimal("0"))
    acct = Account.create()
    first = signup("first@voult.test").json()["token"]
    ch = client.post("/api/wallets/challenge", headers=auth(first),
                     json={"chain": "ethereum", "address": acct.address}).json()
    sig = Account.sign_message(encode_defunct(text=ch["message"]), private_key=acct.key).signature.hex()
    client.post("/api/wallets/link", headers=auth(first), json={"nonce": ch["nonce"], "signature": sig})

    second = signup("second@voult.test").json()["token"]
    blocked = client.post("/api/wallets/challenge", headers=auth(second),
                          json={"chain": "ethereum", "address": acct.address})
    assert blocked.status_code == 409


def test_link_solana_wallet(monkeypatch):
    monkeypatch.setattr(chains, "read_balance", lambda chain, address: Decimal("2.25"))
    token = signup("sol@voult.test").json()["token"]
    key = SigningKey.generate()
    address = base58.b58encode(bytes(key.verify_key)).decode()
    ch = client.post("/api/wallets/challenge", headers=auth(token),
                     json={"chain": "solana", "address": address}).json()
    sig = base58.b58encode(key.sign(ch["message"].encode()).signature).decode()
    assert client.post("/api/wallets/link", headers=auth(token),
                       json={"nonce": ch["nonce"], "signature": sig}).status_code == 200
    wallet = client.get("/api/wallets", headers=auth(token)).json()["wallets"][0]
    assert wallet["symbol"] == "SOL" and wallet["balance"] == "2.25"


def test_bitcoin_linking_is_clearly_marked_coming_soon():
    token = signup("btc@voult.test").json()["token"]
    r = client.post("/api/wallets/challenge", headers=auth(token),
                    json={"chain": "bitcoin", "address": "1BoatSLRHtKNngkdXEeobR76b53LETtpyT"})
    assert r.status_code == 400
    assert "coming soon" in r.json()["detail"]


def test_network_outage_shows_per_wallet_not_a_failed_page(monkeypatch):
    monkeypatch.setattr(chains, "read_balance", lambda chain, address: Decimal("1"))
    token = signup("outage@voult.test").json()["token"]
    acct = Account.create()
    ch = client.post("/api/wallets/challenge", headers=auth(token),
                     json={"chain": "base", "address": acct.address}).json()
    sig = Account.sign_message(encode_defunct(text=ch["message"]), private_key=acct.key).signature.hex()
    client.post("/api/wallets/link", headers=auth(token), json={"nonce": ch["nonce"], "signature": sig})

    def down(chain, address):
        raise chains.ChainError("Could not reach the network right now (URLError).")

    monkeypatch.setattr(chains, "read_balance", down)
    r = client.get("/api/wallets", headers=auth(token))
    assert r.status_code == 200
    assert r.json()["wallets"][0]["balance"] is None
    assert "Could not reach" in r.json()["wallets"][0]["error"]


def test_unlink_wallet(monkeypatch):
    monkeypatch.setattr(chains, "read_balance", lambda chain, address: Decimal("0"))
    token = signup("unlink@voult.test").json()["token"]
    acct = Account.create()
    ch = client.post("/api/wallets/challenge", headers=auth(token),
                     json={"chain": "arbitrum", "address": acct.address}).json()
    sig = Account.sign_message(encode_defunct(text=ch["message"]), private_key=acct.key).signature.hex()
    client.post("/api/wallets/link", headers=auth(token), json={"nonce": ch["nonce"], "signature": sig})
    wallet_id = client.get("/api/wallets", headers=auth(token)).json()["wallets"][0]["id"]
    assert client.delete(f"/api/wallets/{wallet_id}", headers=auth(token)).status_code == 200
    assert client.get("/api/wallets", headers=auth(token)).json()["wallets"] == []
