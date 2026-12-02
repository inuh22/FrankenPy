---
name: python-database-security
description: Database security for Python applications (PostgreSQL, SQLAlchemy 2.x, psycopg 3, Django ORM, Redis) aligned with OWASP Top 10:2025 (A01, A05) and OWASP ASVS 5.0.0 (V1, V8). Covers SQL injection prevention, dynamic SQL identifier allowlisting (psycopg.sql.Identifier), LIKE wildcard escaping, ORM raw-query traps, PostgreSQL Row-Level Security (RLS) with SQLAlchemy tenant binding, least-privilege DB roles, TLS verification, and tenant-safe batch queries. Use when writing SQL/ORM queries, multi-tenant isolation, or database security reviews.
metadata:
  category: 08-security
  python_baseline: ">=3.11"
  standards:
    - OWASP Top 10:2025 (A01, A05)
    - OWASP API Security Top 10:2023 (API1)
    - OWASP ASVS 5.0.0 (V1, V8)
---

# Python Database Security

Defense-in-depth database security controls for Python applications using
PostgreSQL, SQLAlchemy 2.x, `psycopg` 3, Django ORM, and Redis.

Read [`../../../GUARDRAILS.md`](../../../GUARDRAILS.md) for shared operating rules.

## When NOT to Use

- **Schema design, Alembic zero-downtime migrations, EXPLAIN plans, indexing, or general Redis caching** — see
  [`python-database-engineering`](../../06-performance-and-data/python-database-engineering/SKILL.md).
- **Secret storage & credential rotation for DB passwords** — see
  [`python-secrets-and-config-security`](../python-secrets-and-config-security/SKILL.md).

## 1. Parameterized Queries Everywhere (CWE-89)

Never build SQL statements via f-strings, `%` formatting, `.format()`, or `+`
concatenation with runtime or user-supplied values.

```python
from sqlalchemy import Select, select, text
from sqlalchemy.orm import Session


# GOOD: SQLAlchemy 2.x ORM query (automatically parameterized)
def find_order(session: Session, *, order_id: int, tenant_id: str) -> object | None:
    stmt: Select = select(Order).where(
        Order.id == order_id,
        Order.tenant_id == tenant_id,
    )
    return session.execute(stmt).scalar_one_or_none()


# GOOD: SQLAlchemy text() with explicit bound parameters
def count_recent_events(session: Session, *, tenant_id: str, days: int) -> int:
    stmt = text(
        "SELECT COUNT(*) FROM audit_events "
        "WHERE tenant_id = :tenant_id AND created_at >= NOW() - make_interval(days => :days)"
    )
    return int(session.execute(stmt, {"tenant_id": tenant_id, "days": days}).scalar_one())
```

## 2. Dynamic SQL Identifiers (`ORDER BY`, Table/Column Names)

Bind parameters **cannot** parameterize SQL identifiers (table names, column
names, sort directions). Always map user input through a **strict static
allowlist** (and compose with `psycopg.sql.Identifier` / SQLAlchemy column
objects).

```python
from typing import Any

from psycopg import sql
from sqlalchemy import Select, asc, desc, select
from sqlalchemy.sql.elements import ColumnElement

_SORT_COLUMNS: dict[str, ColumnElement[Any]] = {
    "created_at": Order.created_at,
    "total_cents": Order.total_cents,
}


def build_sorted_orders_query(tenant_id: str, sort_by: str, direction: str) -> Select:
    col = _SORT_COLUMNS.get(sort_by)
    if col is None:
        raise ValueError(f"Unsupported sort column: {sort_by!r}")
    if direction not in ("asc", "desc"):
        raise ValueError("Direction must be 'asc' or 'desc'")
    order_clause = asc(col) if direction == "asc" else desc(col)
    return select(Order).where(Order.tenant_id == tenant_id).order_by(order_clause)


def safe_psycopg_dynamic_query(column_name: str) -> sql.Composed:
    allowed = {"created_at", "total_cents"}
    if column_name not in allowed:
        raise ValueError("Invalid column")
    return sql.SQL("SELECT id, {} FROM orders WHERE tenant_id = %s").format(
        sql.Identifier(column_name)
    )
```

## 3. `LIKE` Wildcard Escaping & ORM Traps

- **Escape `LIKE` wildcards** (`%`, `_`, `\`) in user search strings to prevent
  wildcard-expansion DoS or unintended data matching:
  ```python
  escaped = query.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
  stmt = select(Item).where(Item.name.ilike(f"%{escaped}%", escape="\\"))
  ```
- **Audit dangerous ORM escape hatches:** Flag Django `.extra()`, `RawSQL()`,
  `cursor.execute(f"...")`, and SQLAlchemy `text(f"...")` as critical review
  items.
- **Block mass assignment at persistence:** Never unpack raw request dicts into
  ORM constructors (`Model(**payload)`). Validate with Pydantic v2
  (`extra="forbid"`) first.

## 4. Multi-Tenant Isolation & PostgreSQL Row-Level Security (RLS)

Choose the isolation layer proportional to your tenancy model (never skip
application-layer ownership filters + negative BOLA tests):

| Application Model | Required Control |
| --- | --- |
| **Single-tenant / B2C user-owned data** | Mandatory `WHERE owner_id = :user_id` on every query/ViewSet (`get_queryset()`) + automated negative cross-user BOLA tests (`403`/`404`). RLS is optional. |
| **B2B multi-tenant SaaS (shared tables)** | Application `WHERE tenant_id = :tid` filters **PLUS** PostgreSQL **RLS** with transaction-scoped `SET LOCAL` (`set_config(..., true)`) as defense in depth. |

When enabling **PostgreSQL RLS** inside migrations (for B2B multi-tenant tables;
note that pre-auth lookup tables like login `users` or `sessions` typically need
a dedicated narrowly scoped policy or non-RLS lookup role, and `AsyncSession` /
PgBouncer transaction pooling require `SET LOCAL` inside an active transaction —
see [references/postgresql-rls-and-least-privilege.md](references/postgresql-rls-and-least-privilege.md)):

```sql
ALTER TABLE orders ENABLE ROW LEVEL SECURITY;
ALTER TABLE orders FORCE ROW LEVEL SECURITY;

CREATE POLICY orders_tenant_isolation ON orders
    USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid);
```

Bind the tenant inside every request transaction with `SET LOCAL` (never
session-wide `SET`, which leaks across pooled connections!):

```python
from uuid import UUID
from sqlalchemy import text
from sqlalchemy.orm import Session


def set_transaction_tenant(session: Session, tenant_id: str | UUID) -> None:
    """Scope tenant context strictly to the active transaction (pool-safe)."""
    if not session.in_transaction():
        raise RuntimeError("set_transaction_tenant requires an active non-autocommit transaction")
    normalized_tid = str(UUID(str(tenant_id)))
    session.execute(
        text("SELECT set_config('app.current_tenant_id', :tid, true)"),
        {"tid": normalized_tid},
    )
```

- Always index `tenant_id` (or composite `(tenant_id, id)`) so RLS predicates
  remain fast.
- Preserve tenant/authorization filters when refactoring N+1 queries into
  batched `IN (...)` or DataLoader lookups.

## 5. Least-Privilege Roles, TLS & Redis Security

- **Separate DB roles:** Run the application under a least-privilege role
  (`SELECT`, `INSERT`, `UPDATE`, `DELETE` on app tables only — **no** `DDL`,
  `SUPERUSER`, or `BYPASSRLS`). Run Alembic migrations under a separate
  migration role.
- **Enforce verified TLS:** Connect to PostgreSQL with `sslmode=verify-full`
  and to Redis with `rediss://` + certificate verification + Redis ACLs
  (dedicated user/password per service, disabling dangerous commands like
  `FLUSHALL`/`CONFIG` where unneeded).

## Anti-Patterns (Never Ship)

- **BAD — f-string SQL or `ORDER BY {col}`:** Allows direct SQL injection.
- **BAD — Session-scoped `SET app.current_tenant_id` with connection pooling:** Leaks Tenant A's context onto Tenant B's next pooled request (`SET LOCAL` / `set_config(..., true)` only!).
- **BAD — Runtime DB superuser or `BYPASSRLS` role:** Silently disables RLS enforcement.

## References

- [references/sqli-and-dynamic-identifiers.md](references/sqli-and-dynamic-identifiers.md)
- [references/postgresql-rls-and-least-privilege.md](references/postgresql-rls-and-least-privilege.md)

---

*License & Provenance: Distributed under the MIT License
([`LICENSES/MIT.txt`](../../../LICENSES/MIT.txt)). Consolidated and translated
to Python from `agent-skills-standard` (`python-database`,
`database-postgresql`, `database-query-performance`, `common-owasp`, MIT,
Copyright (c) 2026 Hoang Nguyen); historical provenance noted for
`minhhh/agent-skills` (`python-security-audit`, Apache-2.0, Copyright 2026 Mark
Proctor, `mdproctor/cc-praxis`; independently authored with zero retained
Apache-2.0 expression). FrankenPy changes: added Python-native
`psycopg.sql.Identifier` allowlisting, SQLAlchemy 2.x `SET LOCAL` RLS binding,
`LIKE` escaping, and Redis ACL/TLS guidance. See
[`../../../SOURCES.md`](../../../SOURCES.md) and
[`../../../NOTICE`](../../../NOTICE).*
