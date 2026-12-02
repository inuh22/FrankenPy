---
name: python-performance-engineering
description: >-
  Measure-first Python performance engineering: CPU and memory profiling
  (cProfile, py-spy, scalene, memray, tracemalloc, line_profiler), algorithmic
  and data-structure optimization, generator streaming, __slots__, bounded
  caching, async bottleneck diagnosis, and API load/SLO performance testing.
  Use when diagnosing slow Python code, high memory usage, or designing load tests.
---

# Python Performance Engineering

**Measure before optimizing.** Profile realistic workloads, fix algorithmic
and I/O bottlenecks first, and verify every change with before/after benchmarks.
Read [`../../../GUARDRAILS.md`](../../../GUARDRAILS.md) first.

**Boundaries:** SQL query plans, indexing, and ORM N+1 optimization live in
[python-database-engineering](../python-database-engineering/SKILL.md);
Gunicorn/Uvicorn/Nginx deployment tuning in
[python-web-deployment](../../07-tooling-and-packaging/python-web-deployment/SKILL.md);
C/C++/nanobind native extensions in
`../../../native-extensions/`; `asyncio` correctness in
[python-async-concurrency](../../03-async/python-async-concurrency/SKILL.md).

## 1. Profiler Decision Matrix

| Symptom | First Tool | Why |
|---|---|---|
| High CPU in local script/unit benchmark | `cProfile` + `pstats` (stdlib) or **`scalene`** | Deterministic call-graph timing; `scalene` separates Python vs C vs memory |
| Production CPU spikes (low overhead) | **`py-spy`** (sampling profiler) | Attaches to live PID with negligible overhead; generates flamegraphs |
| Memory growth / native C-extension leaks | **`memray`** (Linux/macOS) or **`tracemalloc`** (stdlib) | `memray` tracks both Python and C/native allocations with flamegraphs |
| Single hot function | `line_profiler` | Line-by-line timing inside confirmed hotspot |
| Event-loop latency stalls | `PYTHONASYNCIODEBUG=1` + loop-lag histogram | Spots sync calls blocking `asyncio` |

## 2. High-Impact Python Optimizations

- **Algorithmic & data-structure improvements first:**
  - Replace repeated linear scans (`item in list_of_keys`, `O(n)`) with
    `frozenset`/`set` membership (`O(1)`).
  - Build a dictionary lookup index once before a loop (`by_sku = {p.sku: p for p in catalog}`)
    instead of running nested `O(n * m)` scans.
  - Pre-compile frequently executed regular expressions once at module scope
    (`re.compile(...)`) and review patterns for catastrophic backtracking
    (ReDoS).
  - Per official Pydantic v2 performance guidance, instantiate
    `pydantic.TypeAdapter(...)` once at module scope rather than reconstructing
    validators inside tight loops.
- **Memory footprint:** Stream large files and query cursors with generators
  instead of materializing entire lists; use `@dataclass(slots=True)` for
  high-volume record classes.
- **Bounded caching only:**
  - Always set explicit `maxsize=` on `@functools.lru_cache(maxsize=1024)` (or
    TTL-bounded `cachetools.TTLCache`) — **unbounded `@cache` on user-driven
    keys causes OOM DoS**.
  - Never decorate instance methods directly with `@lru_cache` (the cache key
    retains strong references to `self`, preventing garbage collection).
  - **Multi-worker web warning:** In-memory caches (`@lru_cache`, module dicts)
    are **per-worker process** — under Gunicorn/Uvicorn with `N` workers, memory
    multiplies by `N` and invalidations never propagate across workers; use
    Redis for shared or invalidatable web caches.

## 3. Web-Layer Hot Paths (FastAPI / Django)

- **Reuse outbound HTTP pools:** Instantiate one `httpx.AsyncClient` in FastAPI
  `lifespan` (or shared `httpx.Client` / `urllib3` pool in WSGI) instead of
  opening a fresh TCP+TLS handshake per request.
- **Size workers & threadpools deliberately:** Match Gunicorn/Uvicorn worker
  counts to CPU cores and DB connection pool budgets; remember FastAPI sync
  `def` routes share AnyIO's default 40-thread pool (tune only after measuring
  threadpool saturation).
- **Stream large payloads:** Return `StreamingResponse` / Django
  `StreamingHttpResponse` for CSV/report exports and large downloads rather than
  buffering entire responses in worker RAM.

## 4. API Load Testing & Security Guardrails

- Model realistic traffic mixes and measure **p50 / p95 / p99 latency, error
  rate, and saturation** with `locust` or `k6`.
- Set explicit timeouts on all benchmark HTTP clients (`timeout=5.0`).
- **Authorization required:** Never run load or stress tests against production
  environments or third-party endpoints without explicit written authorization
  and rate limits.

## References

- [CPU & Memory Profiling Workflow (`cProfile`, `py-spy`, `scalene`, `memray`)](references/profiling-cpu-memory.md)
- [Hot-Path Optimization, Bounded Caching & Load Testing](references/optimization-and-load-testing.md)

---
_License & Provenance: Distributed under the MIT License ([LICENSES/MIT.txt](../../../LICENSES/MIT.txt)). Consolidated and deduplicated from `minhhh_agent-skills/python-optimization` (Apache-2.0, Copyright 2026 Mark Proctor; conceptual lineage only), `software-engineering-skills/python-performance-optimization` (MIT), `agent-skills-standard/common-performance-engineering` & `quality-engineering-api-performance-testing` (MIT), and official Python (`cProfile`, `tracemalloc`, `functools.lru_cache`, `dataclasses`, `re`), `memray`, `scalene`, and Pydantic v2 Performance documentation. See [SOURCES.md](../../../SOURCES.md)._
