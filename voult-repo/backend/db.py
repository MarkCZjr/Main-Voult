"""
Postgres connection pool.

DATABASE_URL is required. With Supabase, use the connection string from
Project Settings -> Database. Pooled connections (port 6543) do not support
prepared statements, so prepare_threshold is disabled.

Autocommit is on: each statement is atomic. Money movement is a single SQL
function (post_transfer), so a transfer either fully happens or not at all.
"""

import os
from typing import Optional

from psycopg_pool import ConnectionPool

_pool: Optional[ConnectionPool] = None


def _get_pool() -> ConnectionPool:
    global _pool
    if _pool is None:
        url = os.environ.get("DATABASE_URL")
        if not url:
            raise RuntimeError("DATABASE_URL is not set")
        _pool = ConnectionPool(
            url,
            min_size=1,
            max_size=int(os.getenv("DB_POOL_SIZE", "5")),
            open=True,
            kwargs={"autocommit": True, "prepare_threshold": None},
        )
    return _pool


def conn():
    """Use as: with conn() as c: c.execute(...)"""
    return _get_pool().connection()
