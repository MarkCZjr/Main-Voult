"""
Security middleware for the Voult API and website.

- Security headers on every response (HSTS, nosniff, frame denial, referrer policy).
- A strict Content-Security-Policy on HTML pages.
- Request body size limit (413 above MAX_BODY_BYTES).
- Per-client rate limiting on authentication endpoints (429 with Retry-After).
- API responses are never cached.

Rate limits are kept in memory. Run one instance, or move the counters to
Postgres/Redis before scaling out.

Post-quantum note: nothing here is a custom cipher. Transport security depends
on the hosting platform's TLS, which should use hybrid ML-KEM key exchange.
"""

import os
import threading
import time
from collections import defaultdict, deque

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

MAX_BODY_BYTES = int(os.getenv("MAX_BODY_BYTES", str(64 * 1024)))
TRUST_PROXY = os.getenv("TRUST_PROXY", "0") == "1"  # set to 1 behind Render/Vercel proxies

SECURITY_HEADERS = {
    "Strict-Transport-Security": "max-age=63072000; includeSubDomains",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=(), payment=()",
    "Cross-Origin-Opener-Policy": "same-origin",
}

HTML_CSP = (
    "default-src 'self'; "
    "script-src 'self' 'unsafe-inline'; "
    "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
    "font-src https://fonts.gstatic.com; "
    "img-src 'self' data:; "
    "connect-src 'self'; "
    "object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
)


class RateLimiter:
    """Sliding-window limiter: at most `limit` hits per `window` seconds per key."""

    def __init__(self, limit: int, window: float = 60.0):
        self.limit = limit
        self.window = window
        self._hits = defaultdict(deque)
        self._lock = threading.Lock()

    def allow(self, key: str) -> bool:
        t = time.monotonic()
        with self._lock:
            hits = self._hits[key]
            while hits and t - hits[0] > self.window:
                hits.popleft()
            if len(hits) >= self.limit:
                return False
            hits.append(t)
            return True

    def reset(self) -> None:
        with self._lock:
            self._hits.clear()


AUTH_LIMITER = RateLimiter(int(os.getenv("AUTH_RATE_PER_MIN", "10")), 60.0)


def client_ip(request: Request) -> str:
    if TRUST_PROXY:
        forwarded = request.headers.get("x-forwarded-for")
        if forwarded:
            # The proxy appends the real client address last; earlier entries can be forged.
            return forwarded.split(",")[-1].strip()
    return request.client.host if request.client else "unknown"


def install(app: FastAPI) -> None:
    @app.middleware("http")
    async def guard(request: Request, call_next):
        length = request.headers.get("content-length")
        if length and length.isdigit() and int(length) > MAX_BODY_BYTES:
            return JSONResponse({"detail": "Request is too large."}, status_code=413, headers=SECURITY_HEADERS)

        path = request.url.path
        if request.method == "POST" and (path.startswith("/api/auth/") or path.startswith("/api/mfa/")):
            if not AUTH_LIMITER.allow(client_ip(request)):
                headers = {**SECURITY_HEADERS, "Retry-After": "60"}
                return JSONResponse(
                    {"detail": "Too many attempts. Wait a minute and try again."},
                    status_code=429, headers=headers,
                )

        response = await call_next(request)
        for name, value in SECURITY_HEADERS.items():
            response.headers.setdefault(name, value)
        if path.startswith("/api/"):
            response.headers["Cache-Control"] = "no-store"
        if response.headers.get("content-type", "").startswith("text/html"):
            response.headers["Content-Security-Policy"] = HTML_CSP
        return response
