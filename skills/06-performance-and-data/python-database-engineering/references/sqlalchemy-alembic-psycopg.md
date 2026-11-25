# SQLAlchemy 2.x, Alembic Zero-Downtime Migrations, `psycopg` 3, and `asyncpg`

## SQLAlchemy 2.x Engine & Session Setup

```python
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker


def build_session_factory(database_url: str) -> sessionmaker:
    engine = create_engine(
        database_url,
        pool_size=10,
        max_overflow=10,
        pool_pre_ping=True,
        pool_recycle=1800,
        connect_args={
            "sslmode": "verify-full",
            "options": "-c statement_timeout=5000 -c lock_timeout=2000",
        },
    )
    return sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)
```

## Alembic Safe PostgreSQL Index & Constraint Migrations

Creating a regular index or `ALTER TABLE ... ADD CONSTRAINT ... NOT NULL` on a large table takes an `ACCESS EXCLUSIVE` lock and stalls traffic. Use `CONCURRENTLY` and two-phase `NOT VALID` constraints:

```python
from alembic import op


def upgrade() -> None:
    with op.get_context().autocommit_block():
        op.execute(
            "CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_orders_tenant_created "
            "ON orders (tenant_id, created_at DESC)"
        )
    op.execute(
        "ALTER TABLE orders ADD CONSTRAINT ck_orders_total_nonneg "
        "CHECK (total_cents >= 0) NOT VALID"
    )
    op.execute("ALTER TABLE orders VALIDATE CONSTRAINT ck_orders_total_nonneg")
```

## `psycopg` 3 & `asyncpg` Guidelines

- **`psycopg` 3:** Use `psycopg_pool.ConnectionPool` / `AsyncConnectionPool` with explicit `min_size`, `max_size`, and `timeout`; compose dynamic identifiers strictly via `psycopg.sql.Identifier` + allowlists (see [python-database-security](../../../08-security/python-database-security/SKILL.md)).
- **`asyncpg`:** Create one `asyncpg.create_pool(...)` in app lifespan startup and close cleanly on shutdown; pass positional `$1, $2` bind parameters exclusively.
