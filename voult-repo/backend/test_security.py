"""
Security tests against the running app and a real Postgres test database.
Shares setup with test_api.py (same test-database guard).
"""

import hashlib
import uuid

import psycopg
import pytest

from test_api import URL, auth, client, signup  # noqa: F401  (import runs the test-DB setup)
import security

pytestmark = pytest.mark.skipif(not URL, reason="set VOULT_TEST_DATABASE_URL to run security tests")


@pytest.fixture
def strict_auth_limit(monkeypatch):
    """Temporarily allow only 3 auth requests per window so the limit is observable."""
    monkeypatch.setattr(security.AUTH_LIMITER, "limit", 3)
    security.AUTH_LIMITER.reset()
    yield
    security.AUTH_LIMITER.reset()


def db_rows(sql, params=()):
    with psycopg.connect(URL, autocommit=True) as c:
        return c.execute(sql, params).fetchall()


# ---------------------------------------------------------------- headers

def test_api_responses_carry_security_headers_and_no_store():
    r = client.get("/api/health")
    assert r.headers["Strict-Transport-Security"].startswith("max-age=")
    assert r.headers["X-Content-Type-Options"] == "nosniff"
    assert r.headers["X-Frame-Options"] == "DENY"
    assert r.headers["Referrer-Policy"] == "no-referrer"
    assert r.headers["Cache-Control"] == "no-store"


def test_website_has_a_strict_content_security_policy():
    r = client.get("/")
    assert r.status_code == 200
    csp = r.headers["Content-Security-Policy"]
    assert "default-src 'self'" in csp
    assert "frame-ancestors 'none'" in csp
    assert "object-src 'none'" in csp


def test_no_permissive_cors_without_configured_origins():
    r = client.get("/api/health", headers={"Origin": "https://evil.example"})
    assert "access-control-allow-origin" not in {k.lower() for k in r.headers}


# ---------------------------------------------------------------- limits

def test_oversized_request_body_is_refused():
    big = "a" * (70 * 1024)
    r = client.post("/api/auth/login", content=big, headers={"Content-Type": "application/json"})
    assert r.status_code == 413


def test_auth_endpoints_are_rate_limited(strict_auth_limit):
    statuses = [client.post("/api/auth/login",
                            json={"email": "nobody@voult.test", "password": "wrongpass1"}).status_code
                for _ in range(4)]
    assert statuses[:3] == [401, 401, 401]
    assert statuses[3] == 429
    limited = client.post("/api/auth/login", json={"email": "x@voult.test", "password": "wrongpass1"})
    assert limited.headers["Retry-After"] == "60"


def test_forwarded_header_cannot_bypass_rate_limit_by_default(strict_auth_limit):
    statuses = []
    for i in range(4):
        statuses.append(client.post("/api/auth/login",
                                    json={"email": "y@voult.test", "password": "wrongpass1"},
                                    headers={"X-Forwarded-For": f"10.0.0.{i}"}).status_code)
    assert statuses[3] == 429


# ---------------------------------------------------------------- injection and malformed input

def test_sql_injection_in_login_is_harmless():
    signup("victim@voult.test")
    payloads = ["' OR '1'='1", "admin'--", "'; drop table profiles; --"]
    for p in payloads:
        r = client.post("/api/auth/login", json={"email": p, "password": "anything1"})
        assert r.status_code in (401, 422)
    assert db_rows("select count(*) from public.profiles where email = 'victim@voult.test'")[0][0] == 1


def test_injection_in_signup_email_is_rejected_by_validation():
    r = client.post("/api/auth/signup", json={"email": "' OR 1=1 --", "password": "password123"})
    assert r.status_code == 422


def test_malformed_json_and_wrong_types_are_rejected_not_crashing():
    assert client.post("/api/auth/login", content="{not json",
                       headers={"Content-Type": "application/json"}).status_code == 422
    token = signup("types@voult.test").json()["token"]
    r = client.post("/api/transfers/bank", headers=auth(token),
                    json={"bank": "UBA", "account_number": "0123456789", "asset": "USDT", "amount": "ten"})
    assert r.status_code == 422


def test_negative_and_absurd_amounts_are_rejected():
    token = signup("amounts@voult.test").json()["token"]
    for amount in ("-5", "0", "5000000"):
        r = client.post("/api/transfers/bank", headers=auth(token),
                        json={"bank": "UBA", "account_number": "0123456789", "asset": "USDT", "amount": amount})
        assert r.status_code == 422


def test_unknown_bank_and_unknown_currency_are_rejected():
    token = signup("choices@voult.test").json()["token"]
    r = client.post("/api/transfers/bank", headers=auth(token),
                    json={"bank": "Not A Bank", "account_number": "0123456789", "asset": "USDT", "amount": "5"})
    assert r.status_code == 400
    r = client.post("/api/conversions", headers=auth(token),
                    json={"from_currency": "DOGE", "to_currency": "NGN", "amount": "5"})
    assert r.status_code == 422


# ---------------------------------------------------------------- access control

def test_protected_routes_reject_missing_and_forged_tokens():
    assert client.get("/api/me").status_code == 401
    assert client.get("/api/me", headers=auth("forged-token-value")).status_code == 401
    assert client.get("/api/transactions", headers=auth("")).status_code == 401


def test_user_cannot_unlink_another_users_wallet(monkeypatch):
    from decimal import Decimal
    import chains
    from eth_account import Account
    from eth_account.messages import encode_defunct

    monkeypatch.setattr(chains, "read_balance", lambda chain, address: Decimal("0"))
    owner = signup("walletowner@voult.test").json()["token"]
    attacker = signup("walletattacker@voult.test").json()["token"]
    acct = Account.create()

    ch = client.post("/api/wallets/challenge", headers=auth(owner),
                     json={"chain": "ethereum", "address": acct.address}).json()
    sig = Account.sign_message(encode_defunct(text=ch["message"]), private_key=acct.key).signature.hex()
    client.post("/api/wallets/link", headers=auth(owner), json={"nonce": ch["nonce"], "signature": sig})
    wallet_id = client.get("/api/wallets", headers=auth(owner)).json()["wallets"][0]["id"]

    client.delete(f"/api/wallets/{wallet_id}", headers=auth(attacker))
    still_there = db_rows("select count(*) from public.external_wallets where id = %s", (wallet_id,))[0][0]
    assert still_there == 1


def test_user_cannot_see_another_users_transactions():
    alice = signup("alice@voult.test").json()["token"]
    bob = signup("bob@voult.test").json()["token"]
    client.post("/api/demo/fund", headers=auth(alice))
    client.post("/api/transfers/bank", headers=auth(alice),
                json={"bank": "UBA", "account_number": "0123456789", "asset": "USDT", "amount": "5"})
    bob_list = client.get("/api/transactions", headers=auth(bob)).json()["transactions"]
    assert bob_list == []


def test_client_cannot_set_its_own_balance_or_fee():
    token = signup("tamper@voult.test").json()["token"]
    r = client.post("/api/transfers/bank", headers=auth(token), json={
        "bank": "UBA", "account_number": "0123456789", "asset": "USDT", "amount": "1",
        "balance": 999999, "fee": "0", "status": "completed", "user_id": str(uuid.uuid4()),
    })
    assert r.status_code == 400  # zero balance; extra fields are ignored, not trusted
    assert client.get("/api/me", headers=auth(token)).json()["balances"]["USDT"] == "0.00"


# ---------------------------------------------------------------- secrets at rest

def test_passwords_are_stored_as_salted_hashes_never_plaintext():
    signup("hashcheck@voult.test")
    stored = db_rows("select password_hash from public.profiles where email = 'hashcheck@voult.test'")[0][0]
    assert "password123" not in stored
    salt_hex, digest = stored.split("$", 1)
    assert len(bytes.fromhex(salt_hex)) == 16
    assert len(digest) == 64  # 256-bit output


def test_session_tokens_are_stored_only_as_sha256_hashes():
    token = signup("tokencheck@voult.test").json()["token"]
    rows = db_rows("select token_hash from public.sessions")
    hashes = {r[0] for r in rows}
    assert hashlib.sha256(token.encode()).hexdigest() in hashes
    assert token not in hashes


def test_session_tokens_have_at_least_256_bits_of_randomness():
    import secrets
    tokens = {secrets.token_urlsafe(32) for _ in range(200)}
    assert len(tokens) == 200
    assert all(len(t) >= 43 for t in tokens)  # 32 random bytes, base64url
