# Hot-Path Optimization, Bounded Caching, and Load Testing

## High-Value Python Hot-Path Patterns

1. **Hash-based lookups:** Convert repeated membership lists into `frozenset` or key-indexed dicts before looping (`O(1)` vs `O(n)`).
2. **String assembly:** Accumulate fragments in a list and join once (`"".join(parts)`) instead of repeated `+=` concatenation in loops.
3. **Streaming I/O:** Process large files line-by-line (`for line in fh:`) or in fixed-size chunks instead of loading entire payloads into memory.
4. **Compact records:** Add `slots=True` to high-volume dataclasses (`@dataclass(frozen=True, slots=True)`) to eliminate per-instance `__dict__` overhead.
5. **Hoist loop-invariant setup:** Compile hot regexes (`re.compile(...)`) and instantiate Pydantic `TypeAdapter(...)` once at module scope (per official Pydantic v2 performance docs).
6. **Batch external I/O:** Consolidate per-item DB/HTTP calls into bulk queries (`executemany`, `SELECT ... WHERE id = ANY(:ids)`).

## Safe Bounded Caching

```python
import functools


@functools.lru_cache(maxsize=512)
def normalize_currency_code(raw: str) -> str:
    return raw.strip().upper()
```

- Always bound in-memory caches with an explicit `maxsize` (never `maxsize=None` or `@cache` on user-controlled inputs).
- Do not place `@lru_cache` directly on instance methods because the cache retains `self` references until eviction.
- In multi-worker Gunicorn/Uvicorn deployments, in-process caches are isolated per worker (never shared across processes); use Redis for shared caching, rate limits, or invalidatable state.

## Load Testing & SLO Discipline

- Define SLOs up front (e.g., p95 < 150 ms, p99 < 400 ms, 5xx < 0.1% at target RPS).
- Ramp load gradually and monitor DB pool saturation, GC pauses, and RSS slope alongside latency percentiles.
- Run load tests only against authorized staging/perf environments with realistic data volumes and explicit client timeouts (`httpx.Timeout(5.0)`).

---
_License & Sources: Distributed under the MIT License ([LICENSES/MIT.txt](../../../../LICENSES/MIT.txt)). `minhhh_agent-skills/python-optimization` (Apache-2.0, Copyright 2026 Mark Proctor; conceptual lineage only), `software-engineering-skills/python-performance-optimization` (MIT), `agent-skills-standard/quality-engineering-api-performance-testing` (MIT), and official Python & Pydantic v2 Performance documentation._
