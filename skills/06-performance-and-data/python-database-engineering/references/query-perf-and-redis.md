# EXPLAIN-Driven Indexing, N+1 Remedies, and Redis Caching

## Reading `EXPLAIN (ANALYZE, BUFFERS)`

Before adding an index:
1. Run `EXPLAIN (ANALYZE, BUFFERS)` on staging with production-like row counts.
2. Look for `Seq Scan` with high `Rows Removed by Filter`, external disk sorts, or nested loops executing thousands of times.
3. Order composite B-tree index columns by **equality predicates first, then range/sort columns** (e.g., `(tenant_id, status, created_at DESC)`).
4. Use partial indexes (`WHERE deleted_at IS NULL`) when queries consistently filter active rows.

## Preventing N+1 Regressions in Tests

Assert query counts in integration tests using SQLAlchemy's `before_cursor_execute` event listener so an accidental lazy-load loop fails CI immediately.

## Redis Caching Patterns

- **Cache-Aside with Jittered TTL:**
  ```python
  import json
  import random


  def cache_set_json(redis_client, key: str, payload: dict, *, base_ttl: int = 300) -> None:
      jitter = random.randint(0, max(1, base_ttl // 10))  # noqa: S311 -- non-security TTL jitter
      redis_client.setex(key, base_ttl + jitter, json.dumps(payload))
  ```
- **Stampede protection:** Use probabilistic early expiration or short single-flight locks (`SET lock_key 1 NX EX 5`) for expensive cache misses.
- **Namespace keys by tenant & schema version:** `f"v2:tenant:{tenant_id}:plan:{plan_id}"` so schema upgrades never serve stale shapes and tenants can never collide.
- **Security baseline:** Always use `rediss://` (TLS), Redis ACLs, and JSON serialization (never `pickle`).
