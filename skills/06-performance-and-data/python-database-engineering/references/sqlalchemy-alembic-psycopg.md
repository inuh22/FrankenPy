# SQLAlchemy 2.x (Sync & Async), Alembic Zero-Downtime Migrations, `psycopg` 3, and `asyncpg`

## 1. SQLAlchemy 2.x Sync Engine & Session Setup

Make TLS mode configurable by environment (defaulting to strict `verify-full` in
production and allowing `prefer`/`disable` only on local dev/CI containers):

```python
import os
from sqlalchemy import create_engine
from sqlalchemy.engine import make_url
from sqlalchemy.orm import sessionmaker


def build_session_factory(
    database_url: str,
    *,
    sslmode: str | None = None,
) -> sessionmaker:
    url = make_url(database_url)
    # libpq-style connect_args apply to psycopg/psycopg2; asyncpg uses
    # ssl=ssl_ctx & server_settings={"statement_timeout": "5000", "lock_timeout": "2000"}.
    connect_args: dict[str, object] = {}
    if url.get_backend_name() == "postgresql" and url.get_driver_name() in ("psycopg", "psycopg2"):
        connect_args = {
            "sslmode": sslmode or os.environ.get("PGSSLMODE", "verify-full"),
            "options": "-c statement_timeout=5000 -c lock_timeout=2000",
        }
    engine = create_engine(
        url,
        pool_size=10,
        max_overflow=10,
        pool_pre_ping=True,
        pool_recycle=1800,
        connect_args=connect_args,
    )
    return sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)
```

## 2. SQLAlchemy 2.x Async Setup (FastAPI / ASGI + `asyncpg` / PgBouncer)

In async web services, **always** set `expire_on_commit=False` on
`async_sessionmaker` (preventing `MissingGreenlet` when reading attributes after
`commit()`) and mark ORM relationships `lazy="raise"` so accidental lazy loads
fail loudly in tests rather than exploding in production. Behind PgBouncer in
transaction-pooling mode, set `statement_cache_size=0` for `asyncpg`:

```python
import ssl
from collections.abc import AsyncIterator
from fastapi import Request
from sqlalchemy import MetaData
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.orm import DeclarativeBase

# Explicit naming convention guarantees deterministic Alembic constraint & index names.
NAMING_CONVENTION = {
    "ix": "ix_%(column_0_label)s",
    "uq": "uq_%(table_name)s_%(column_0_name)s",
    "ck": "ck_%(table_name)s_%(constraint_name)s",
    "fk": "fk_%(table_name)s_%(column_0_name)s_%(referred_table_name)s",
    "pk": "pk_%(table_name)s",
}


class Base(DeclarativeBase):
    metadata = MetaData(naming_convention=NAMING_CONVENTION)


def build_async_engine(
    database_url: str,
    *,
    using_pgbouncer: bool = False,
    require_tls: bool = True,
) -> AsyncEngine:
    connect_args: dict[str, object] = {
        "server_settings": {"statement_timeout": "5000", "lock_timeout": "2000"},
    }
    if require_tls:
        connect_args["ssl"] = ssl.create_default_context()
    if using_pgbouncer:
        # Disable asyncpg prepared-statement cache in PgBouncer transaction-pooling mode.
        connect_args["statement_cache_size"] = 0
    return create_async_engine(
        database_url,
        pool_size=5,
        max_overflow=5,
        pool_pre_ping=True,
        pool_recycle=1800,
        connect_args=connect_args,
    )


def build_async_session_factory(engine: AsyncEngine) -> async_sessionmaker[AsyncSession]:
    return async_sessionmaker(engine, autoflush=False, expire_on_commit=False)


async def get_session(request: Request) -> AsyncIterator[AsyncSession]:
    async with request.app.state.session_factory() as session:
        yield session
```

> **Multi-Worker Connection Pool Sizing Formula:**
> Always bound total database connections across every replica and worker:
> `replicas × workers_per_replica × (pool_size + max_overflow) + background_workers + admin_headroom < postgres_max_connections`
> (leave ≥ 15–20% headroom or place PgBouncer in front of PostgreSQL).

## 3. Alembic Safe PostgreSQL Index & Constraint Migrations

Creating a regular index or `ALTER TABLE ... ADD CONSTRAINT ... NOT NULL` on a large table takes an `ACCESS EXCLUSIVE` lock and stalls traffic. Use `CONCURRENTLY` and two-phase `NOT VALID` constraints:

```python
from alembic import op


def upgrade() -> None:
    # Fail fast instead of queuing behind a long-running query and stalling traffic.
    op.execute("SET lock_timeout = '2s'")
    with op.get_context().autocommit_block():
        op.execute(
            "CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_orders_tenant_created "
            "ON orders (tenant_id, created_at DESC)"
        )
        # Run ADD ... NOT VALID and VALIDATE in separate committed statements so the
        # brief ACCESS EXCLUSIVE lock from ADD is released before the full-table scan.
        op.execute(
            "ALTER TABLE orders ADD CONSTRAINT ck_orders_total_nonneg "
            "CHECK (total_cents >= 0) NOT VALID"
        )
        op.execute("ALTER TABLE orders VALIDATE CONSTRAINT ck_orders_total_nonneg")
```

### Alembic Production Deployment Checklist

1. **Run migrations in a single pre-deploy release job** (never inside Gunicorn/Uvicorn worker startup, where parallel workers race on `alembic_version`).
2. **Always configure `MetaData(naming_convention=...)`** on `DeclarativeBase` so Alembic never emits unnamed constraints that break future `drop_constraint()` migrations.
3. **Review every `alembic revision --autogenerate` output manually:** autogenerate can misinterpret column renames as drop+add (data loss!) and misses partial indexes or expression indexes unless configured.
4. **Set `SET lock_timeout = '2s'`** in DDL migrations so a lock conflict aborts cleanly rather than queueing every incoming web request behind a blocked `ALTER TABLE`.
5. **Check migration drift in CI** (`alembic check`) so unmigrated model changes fail before merge.

## 4. `psycopg` 3 & `asyncpg` Guidelines

- **`psycopg` 3:** Use `psycopg_pool.ConnectionPool` / `AsyncConnectionPool` with explicit `min_size`, `max_size`, and `timeout`; compose dynamic identifiers strictly via `psycopg.sql.Identifier` + allowlists (see [python-database-security](../../../08-security/python-database-security/SKILL.md)).
- **`asyncpg`:** Create one `asyncpg.create_pool(...)` in app lifespan startup and close cleanly on shutdown; pass positional `$1, $2` bind parameters exclusively.
