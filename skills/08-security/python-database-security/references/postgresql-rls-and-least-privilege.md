# PostgreSQL Row-Level Security (RLS), Least-Privilege Roles, and Redis Hardening

## Multi-Tenant Isolation with PostgreSQL RLS + SQLAlchemy `SET LOCAL`

Connection pools reuse sessions across tenants. **Never** use session-scoped `SET app.tenant_id = ...` without transaction scoping, because pooled connections can leak tenant context to the next request. Always bind tenant context inside a transaction with `SET LOCAL` (or `set_config(..., true)`):

```sql
ALTER TABLE invoices ENABLE ROW LEVEL SECURITY;
ALTER TABLE invoices FORCE ROW LEVEL SECURITY;

CREATE POLICY tenant_isolation ON invoices
  USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid)
  WITH CHECK (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid);
```

> **Pool-recycle safety:** After a `SET LOCAL` transaction ends or rolls back on a pooled PostgreSQL connection, `current_setting('app.current_tenant_id', true)` returns `''` (not `NULL`). Wrapping with `NULLIF(..., '')` prevents `22P02` (`invalid input syntax for type uuid: ""`) and cleanly evaluates to fail-closed (`0` rows).

```python
from contextlib import contextmanager
from uuid import UUID
from sqlalchemy import text
from sqlalchemy.orm import Session, sessionmaker

@contextmanager
def tenant_transaction(SessionLocal: sessionmaker[Session], tenant_id: UUID):
    with SessionLocal() as session:
        with session.begin():
            session.execute(
                text("SELECT set_config('app.current_tenant_id', :tid, true)"),
                {"tid": str(tenant_id)},
            )
            yield session
```

## Least-Privilege Database Role Separation

| Role | Grants | Usage |
|---|---|---|
| `app_migrator` | `CREATE`, `ALTER`, `DROP` on schema | CI/CD Alembic migrations only (short-lived job credentials) |
| `app_runtime` | `SELECT`, `INSERT`, `UPDATE`, `DELETE` on app tables; **no `SUPERUSER`, no `BYPASSRLS`, no DDL** | Runtime application pods/workers |
| `app_readonly` | `SELECT` on specific reporting views/tables | BI/analytics and read replicas |

## Transport, Timeouts, and Connection Hardening

- Require TLS (`sslmode=verify-full` with explicit CA root cert in production, not `sslmode=prefer` or `disable`).
- Enforce statement and lock timeouts (`options=-c statement_timeout=5000 -c lock_timeout=2000`) to prevent runaway queries and lock exhaustion.
- Never log raw DSNs containing passwords; pass credentials via structured parameters or secret-store injection.

## Redis Security Baseline

- Require Redis 6+ **ACLs** with per-service users (`ACL SETUSER app_cache on >strongpass ~cache:* +@read +@write -@dangerous`) rather than the shared default user.
- Enforce **TLS** (`rediss://` with certificate verification) and bind to private interfaces only.
- Disable or rename dangerous admin commands (`FLUSHALL`, `CONFIG`, `EVAL` if unused, `DEBUG`).
- Never store raw pickled Python objects in Redis (use JSON/msgpack to prevent cache-poisoning RCE).
