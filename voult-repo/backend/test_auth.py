"""
Tests for email verification, password reset and two-factor sign-in.
Shares the test database setup in test_api.py.
"""

import time

import psycopg
import pyotp
import pytest

from test_api import URL, auth, client, signup  # noqa: F401  (runs test-DB setup)
import mailer

pytestmark = pytest.mark.skipif(not URL, reason="set VOULT_TEST_DATABASE_URL to run auth tests")


def db(sql, params=()):
    with psycopg.connect(URL, autocommit=True) as c:
        return c.execute(sql, params).fetchall()


def db_exec(sql, params=()):
    with psycopg.connect(URL, autocommit=True) as c:
        c.execute(sql, params)


def last_link(email: str, kind: str) -> str:
    links = [m for m in mailer.OUTBOX if m["to"] == email and m["kind"] == kind]
    return links[-1]["token"]


def current_step() -> int:
    return int(time.time()) // 30


# ---------------------------------------------------------------- email verification

def test_unverified_account_cannot_move_money():
    r = client.post("/api/auth/signup", json={"email": "unverified@voult.test", "password": "password123"})
    token = r.json()["token"]
    me = client.get("/api/me", headers=auth(token)).json()["user"]
    assert me["verified"] is False
    blocked = client.post("/api/transfers/bank", headers=auth(token), json={
        "bank": "UBA", "account_number": "0123456789", "asset": "USDT", "amount": "1",
    })
    assert blocked.status_code == 403
    assert "Verify your email" in blocked.json()["detail"]


def test_verification_link_works_once_and_expired_or_wrong_links_fail():
    client.post("/api/auth/signup", json={"email": "verify@voult.test", "password": "password123"})
    token_link = last_link("verify@voult.test", "verify_email")
    assert client.post("/api/auth/verify", json={"token": "x" * 30}).status_code == 400
    assert client.post("/api/auth/verify", json={"token": token_link}).status_code == 200
    assert client.post("/api/auth/verify", json={"token": token_link}).status_code == 400  # single use


def test_expired_verification_link_is_refused():
    client.post("/api/auth/signup", json={"email": "expiry@voult.test", "password": "password123"})
    link = last_link("expiry@voult.test", "verify_email")
    db_exec("update public.auth_tokens set expires_at = now() - interval '1 minute' "
            "where user_id = (select id from public.profiles where email = 'expiry@voult.test')")
    assert client.post("/api/auth/verify", json={"token": link}).status_code == 400


def test_resend_verification_sends_a_new_link():
    r = client.post("/api/auth/signup", json={"email": "resend@voult.test", "password": "password123"})
    before = len([m for m in mailer.OUTBOX if m["to"] == "resend@voult.test"])
    assert client.post("/api/auth/resend-verification", headers=auth(r.json()["token"])).status_code == 200
    after = len([m for m in mailer.OUTBOX if m["to"] == "resend@voult.test"])
    assert after == before + 1


# ---------------------------------------------------------------- password reset

def test_forgot_password_gives_the_same_answer_for_unknown_emails():
    known = client.post("/api/auth/forgot", json={"email": "unknown-person@voult.test"})
    signup("forgot@voult.test")
    existing = client.post("/api/auth/forgot", json={"email": "forgot@voult.test"})
    assert known.status_code == existing.status_code == 200
    assert known.json() == existing.json()
    assert not [m for m in mailer.OUTBOX if m["to"] == "unknown-person@voult.test"]


def test_reset_changes_password_signs_out_everywhere_and_is_single_use():
    old_token = signup("reset@voult.test").json()["token"]
    client.post("/api/auth/forgot", json={"email": "reset@voult.test"})
    link = last_link("reset@voult.test", "reset_password")

    r = client.post("/api/auth/reset", json={"token": link, "password": "brandnewpass1"})
    assert r.status_code == 200
    assert client.post("/api/auth/reset", json={"token": link, "password": "anotherpass1"}).status_code == 400

    assert client.get("/api/me", headers=auth(old_token)).status_code == 401
    assert client.post("/api/auth/login", json={"email": "reset@voult.test", "password": "password123"}).status_code == 401
    assert client.post("/api/auth/login", json={"email": "reset@voult.test", "password": "brandnewpass1"}).status_code == 200


def test_reset_rejects_short_password_and_bad_token():
    signup("short@voult.test")
    client.post("/api/auth/forgot", json={"email": "short@voult.test"})
    link = last_link("short@voult.test", "reset_password")
    assert client.post("/api/auth/reset", json={"token": link, "password": "short"}).status_code == 422
    assert client.post("/api/auth/reset", json={"token": "y" * 30, "password": "longenough1"}).status_code == 400


def test_password_reset_tokens_are_stored_only_as_hashes():
    import hashlib
    signup("hashtoken@voult.test")
    client.post("/api/auth/forgot", json={"email": "hashtoken@voult.test"})
    link = last_link("hashtoken@voult.test", "reset_password")
    stored = {r[0] for r in db("select token_hash from public.auth_tokens")}
    assert hashlib.sha256(link.encode()).hexdigest() in stored
    assert link not in stored


# ---------------------------------------------------------------- two-factor sign-in

def enable_mfa(email: str, token: str) -> str:
    setup = client.post("/api/mfa/setup", headers=auth(token))
    assert setup.status_code == 200
    secret = setup.json()["secret"]
    assert client.post("/api/mfa/enable", headers=auth(token), json={"code": "000000"}).status_code == 400
    code = pyotp.TOTP(secret).at(current_step() * 30)
    assert client.post("/api/mfa/enable", headers=auth(token), json={"code": code}).status_code == 200
    return secret


def test_two_factor_full_flow_with_replay_protection():
    token = signup("mfa@voult.test").json()["token"]
    secret = enable_mfa("mfa@voult.test", token)

    login = client.post("/api/auth/login", json={"email": "mfa@voult.test", "password": "password123"})
    assert login.status_code == 200
    assert "token" not in login.json() and login.json()["mfa_required"] is True
    mfa_token = login.json()["mfa_token"]

    # Use the next time step, because the enable step is already consumed.
    next_code = pyotp.TOTP(secret).at((current_step() + 1) * 30)
    done = client.post("/api/auth/mfa", json={"mfa_token": mfa_token, "code": next_code})
    assert done.status_code == 200 and "token" in done.json()

    # Same challenge cannot be reused.
    assert client.post("/api/auth/mfa", json={"mfa_token": mfa_token, "code": next_code}).status_code == 401

    # The same code cannot be replayed in a new login.
    login2 = client.post("/api/auth/login", json={"email": "mfa@voult.test", "password": "password123"}).json()
    replay = client.post("/api/auth/mfa", json={"mfa_token": login2["mfa_token"], "code": next_code})
    assert replay.status_code == 401


def test_sign_in_code_allows_five_attempts_then_the_step_expires():
    token = signup("bruteforce@voult.test").json()["token"]
    secret = enable_mfa("bruteforce@voult.test", token)
    login = client.post("/api/auth/login", json={"email": "bruteforce@voult.test", "password": "password123"}).json()
    right = pyotp.TOTP(secret).at((current_step() + 1) * 30)
    wrong_codes = ["111111", "222222", "333333", "444444", "555555"]
    for code in wrong_codes:
        assert client.post("/api/auth/mfa", json={"mfa_token": login["mfa_token"], "code": code}).status_code == 401
    # Even the correct code no longer works after five attempts.
    assert client.post("/api/auth/mfa", json={"mfa_token": login["mfa_token"], "code": right}).status_code == 401


def test_totp_secret_is_encrypted_at_rest():
    token = signup("encrypt@voult.test").json()["token"]
    secret = enable_mfa("encrypt@voult.test", token)
    stored = db("select totp_secret from public.profiles where email = 'encrypt@voult.test'")[0][0]
    assert secret not in stored
    import mfa
    assert mfa.decrypt_secret(stored) == secret


def test_disabling_two_factor_requires_a_current_code():
    token = signup("disable@voult.test").json()["token"]
    secret = enable_mfa("disable@voult.test", token)
    assert client.post("/api/mfa/disable", headers=auth(token), json={"code": "123456"}).status_code == 400
    code = pyotp.TOTP(secret).at((current_step() + 1) * 30)
    assert client.post("/api/mfa/disable", headers=auth(token), json={"code": code}).status_code == 200
    login = client.post("/api/auth/login", json={"email": "disable@voult.test", "password": "password123"})
    assert "token" in login.json()


def test_setup_refused_when_two_factor_already_on():
    token = signup("twice@voult.test").json()["token"]
    enable_mfa("twice@voult.test", token)
    assert client.post("/api/mfa/setup", headers=auth(token)).status_code == 409


def test_mfa_endpoints_require_a_signed_in_user():
    assert client.post("/api/mfa/setup").status_code == 401
    assert client.post("/api/auth/mfa", json={"mfa_token": "z" * 30, "code": "123456"}).status_code == 401
