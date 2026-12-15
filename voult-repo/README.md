# Voult Finance

Payments and wallet platform: bank and bill payments, a USDT/USDC/NGN ledger, and non-custodial linking of Ethereum, Polygon, BNB Chain, Arbitrum, Base and Solana wallets.

Test environment only. Nothing here moves real money yet.

## Layout
- `sql/001_core.sql`, `sql/002_wallets.sql`, `sql/003_auth.sql`: database schema (apply in order)
- `backend/`: FastAPI API on Postgres (Supabase). Deploy to Render.
- `static/`: the website (single HTML file). Deploy to Vercel.

## Run locally
    cd backend
    python -m venv .venv && source .venv/bin/activate   # Windows: .venv\Scripts\activate
    pip install -r requirements.txt
    export DATABASE_URL="postgresql://..."             # Supabase: Project Settings > Database
    uvicorn main:app --reload --port 8000

Open http://127.0.0.1:8000 (website) or /docs (API).

## Tests
Offline tests need nothing else:

    pytest -q test_chains.py

API tests run against a throwaway Postgres database. The name must contain "test", because the suite resets the public schema:

    export VOULT_TEST_DATABASE_URL="postgresql://.../voult_test"
    pytest -q

## Deploy
- Supabase: run `sql/001_core.sql`, `sql/002_wallets.sql`, then `sql/003_auth.sql` in order.
- Website: in `static/index.html`, set the `voult-api` meta tag, and in `static/vercel.json` replace the Render address in the Content-Security-Policy.
- Render: New > Blueprint, pick this repo. Set `DATABASE_URL` (Supabase pooler string), `ALLOWED_ORIGINS` (the Vercel address), `APP_URL` (the Vercel address, used in email links), `TOTP_ENC_KEY` (32 random bytes, base64), `RESEND_API_KEY`, and set `DEMO_MODE=0` for anything public.
- Vercel: New Project, pick this repo, set Root Directory to `static`, no build step.

## Still to build
- Signed on-chain sends from the user's own wallet (transaction construction, signing in the browser, and broadcast verification)
- Bitcoin wallet linking (message-signature verification)
- Recovery codes for two-factor sign-in
- Live fiat off-ramp through a licensed partner
- Email provider configured (RESEND_API_KEY)

## Limits
- Public RPC endpoints are rate-limited. Use dedicated provider keys (RPC_ETHEREUM, RPC_SOLANA, and so on) before real traffic.
- The ledger's USDT/USDC/NGN balances are internal. Real on-chain custody needs licensing.
