# Security posture

## Reporting
Send vulnerability reports privately to the maintainer. Do not open public issues.

## Post-quantum readiness

| Area | Status | Notes |
|---|---|---|
| Session tokens | Ready | 256-bit random, stored only as SHA-256 hashes. Grover halves this to 128 bits, which remains adequate. |
| Password storage | Ready, with a plan | PBKDF2-SHA256 with a per-user 16-byte salt and 200,000 iterations. Planned: move to Argon2id. |
| Two-factor secrets | Ready | AES-256-GCM at rest, key held outside the database (TOTP_ENC_KEY). |
| Data at rest | Platform | Supabase encrypts storage. Confirm the provider's encryption-at-rest settings. |
| Transport (TLS) | Platform dependent | Protects against record-now, decrypt-later attacks only if the host negotiates hybrid ML-KEM key exchange. Verify with the hosting provider. |
| Application signatures | Not used | No custom signatures yet. When Voult signs its own messages, use NIST FIPS 204 (ML-DSA) or FIPS 205 (SLH-DSA). |
| Wallet ownership proofs | Classical | Ethereum uses secp256k1 and Solana uses Ed25519. These are not quantum-resistant, but they only prove ownership at the time of a one-time challenge. Voult cannot change chain cryptography. Users should move assets to post-quantum wallets when their chains support them. |

We do not write custom cryptography. All primitives come from the Python standard library, `eth-account`, and PyNaCl.

## Controls in place
- Security headers on every response: HSTS, nosniff, frame denial, referrer policy, and permissions policy.
- Strict Content-Security-Policy on the website.
- Request body limit of 64 KB.
- Rate limit of 10 requests per minute per client on authentication endpoints.
- Account lockout for 15 minutes after 5 failed logins.
- Parameterised SQL throughout. No string concatenation into queries.
- Row-level security on every Voult table. The public key cannot read or write data.
- Money movement enforced by a database function that locks the wallet row, so overdrafts and double-spends fail.
- Wallet linking requires a signature over a server-issued, single-use, expiring challenge.
- Responses from `/api/` are never cached.

## Controls added in this release
- Email verification required before moving money or linking wallets. Links are single-use and expire after 24 hours.
- Password reset: links expire after 30 minutes, are single-use, and sign the user out of every session.
- Forgotten-password requests return the same response for every email, so they don't reveal which accounts exist.
- Two-factor sign-in (TOTP, RFC 6238). Secrets are encrypted with AES-256-GCM. Each code works once, and each sign-in step allows five code attempts.
- Sign-in responses don't say whether the password or the email was wrong.

## Known gaps before public launch
- Rate limits are in memory. Use one instance, or move the counters to Postgres or Redis before scaling out.
- The website's inline script is allowed by the content policy. Move it to a file and remove `unsafe-inline`.
- The website keeps the session token in memory only. A page reload signs the user out. Move to an HTTP-only cookie before launch.
- Email delivery depends on the provider you configure (Resend recommended). Until one is configured, no email is sent.
- Recovery codes for two-factor sign-in are not issued yet, so a user who loses their authenticator must contact support.
- The Supabase advisor flags a platform function `rls_auto_enable()` that anonymous users can call. Revoke it after confirming it's not needed.
- No independent penetration test has been done. The tests in `backend/test_security.py` and `backend/test_auth.py` are internal checks only.
- Public RPC endpoints are rate-limited and not provider-grade.

## Dependency hygiene
Run `pip-audit -r backend/requirements.txt` before every release. Enable Dependabot alerts on GitHub.
