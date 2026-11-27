---
name: python-database-engineering
description: >-
  Production Python data-layer engineering for SQL, PostgreSQL, SQLAlchemy 2.x,
  Alembic, psycopg 3, asyncpg, and Redis: repository seams, explicit
  transaction and connection-pool ownership, expand-backfill-contract
  zero-downtime migrations, EXPLAIN-driven indexing, N+1 amplification remedies
  preserving tenant scope and pagination, and Redis caching/TTL design.
  Excludes MongoDB and SAP HANA.
---

# Python Database Engineering (SQL, PostgreSQL, SQLAlchemy 2.x & Redis)

Build fast, reliable, parameterized Python data layers for relational SQL
(**PostgreSQL**, **SQLAlchemy 2.x**, **Alembic**, **`psycopg` 3**, **`asyncpg`**)
and **Redis**. Read [`../../../GUARDRAILS.md`](../../../GUARDRAILS.md) first.

**Boundaries:** Deep SQL-injection threat models, dynamic identifier
allowlisting (`psycopg.sql.Identifier`), PostgreSQL RLS policies, and
least-privilege DB roles live in
[python-database-security](../../08-security/python-database-security/SKILL.md).
**MongoDB and SAP HANA are explicitly out of scope.**

## 1. Repository Seams, Pools & Explicit Transactions

- **SQLAlchemy 2.x style only:** Use `select()`, `session.get()`,
  `session.scalars()`, and `Mapped[...]` — never legacy 1.x `session.query()`.
- **One business action = one transaction:** Open transactions at the service
  boundary (`with session.begin():` or `async with session.begin():`), never
  sprinkled across nested helpers; keep external HTTP calls **outside** open DB
  transactions to avoid holding locks/connections.
- **Explicit connection pools & timeouts:** Configure `pool_size`,
  `max_overflow`, `pool_pre_ping=True`, `pool_recycle`, and PostgreSQL
  `statement_timeout` / `lock_timeout`. Require TLS (`sslmode=verify-full` in
  production).
- **Parameterized queries everywhere:** Zero f-string or `%` SQL interpolation;
  defer dynamic `ORDER BY` / table identifiers to
  [python-database-security](../../08-security/python-database-security/SKILL.md).

## 2. N+1 Query Amplification & Indexing Discipline

- **Classify N+1 findings by evidence:** `observed` (SQL log / query count
  test), `confirmed-in-code` (lazy relationship accessed in loop), or
  `suspected`.
- **Fix with bounded eager/batch loading — preserving pagination & tenant scope:**
  Use `selectinload()` (for collections) or `joinedload()` (for scalar
  many-to-one) on SQLAlchemy 2.x queries, **always retaining `WHERE tenant_id = :tid`
  and `LIMIT`**.
- **EXPLAIN before indexing:** Run `EXPLAIN (ANALYZE, BUFFERS)` on realistic
  cardinalities before adding indexes; create production PostgreSQL indexes with
  `CREATE INDEX CONCURRENTLY` (outside a transaction block in Alembic
  `op.get_context().autocommit_block()`).

```python
from sqlalchemy import select
from sqlalchemy.orm import Session, selectinload


def list_tenant_orders_with_items(
    session: Session, *, tenant_id: str, limit: int = 50
):
    safe_limit = min(max(limit, 1), 100)
    stmt = (
        select(Order)
        .options(selectinload(Order.items))
        .where(Order.tenant_id == tenant_id)
        .order_by(Order.created_at.desc())
        .limit(safe_limit)
    )
    return list(session.scalars(stmt))
```

## 3. Zero-Downtime Migrations (Expand → Backfill → Contract)

Never run destructive `ALTER TABLE DROP COLUMN` or blocking full-table rewrites
in a single deploy while old app instances are still running:
1. **Expand:** Add nullable new column / new table / `CONCURRENTLY` index; deploy
   app writing to both old and new shapes.
2. **Backfill:** Migrate historical rows in bounded batches with throttling.
3. **Contract:** Switch reads to the new column, enforce non-null without long
   `ACCESS EXCLUSIVE` locks (on **PostgreSQL ≤ 17**: add
   `CHECK (col IS NOT NULL) NOT VALID`, run `VALIDATE CONSTRAINT` in a separate
   transaction, then `ALTER COLUMN col SET NOT NULL` and drop the redundant
   check; on **PostgreSQL 18+**: `ALTER TABLE ... ADD CONSTRAINT ... NOT NULL col NOT VALID`
   followed by `VALIDATE CONSTRAINT`), then drop the obsolete column in a later
   release.

## 4. Redis Caching Discipline

- Always set explicit **TTL with random jitter** (prevents synchronized cache
  stampedes); configure `maxmemory` and an explicit eviction policy
  (`allkeys-lru` / `volatile-lru`).
- Use TLS (`rediss://`), Redis ACLs, and JSON serialization — **never** `pickle`
  objects into Redis (cache-poisoning RCE).

## References

- [SQLAlchemy 2.x, Alembic Zero-Downtime Migrations, `psycopg` 3 & `asyncpg`](references/sqlalchemy-alembic-psycopg.md)
- [EXPLAIN Indexing, N+1 Remedies & Redis Caching Patterns](references/query-perf-and-redis.md)

---
_Provenance: Consolidated and translated to idiomatic Python from `agent-skills-standard/python-database`, `database-postgresql`, `database-query-performance`, `database-migrations`, `database-transactions`, `database-schema-design`, & `database-redis` (MIT). MongoDB and SAP HANA excluded per FrankenPy scope. See [SOURCES.md](../../../SOURCES.md)._
