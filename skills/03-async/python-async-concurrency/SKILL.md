---
name: python-async-concurrency
description: >-
  Resilient Python 3.11+ asyncio and concurrency engineering: sync-vs-async
  selection, isolating blocking I/O and CPU work (asyncio.to_thread vs
  ProcessPoolExecutor), structured concurrency (asyncio.TaskGroup), bounded
  fan-out (Semaphore and bounded Queue), cancellation propagation,
  asyncio.timeout, async generator finalization (aclosing), and AsyncExitStack.
  Use when writing, auditing, or debugging async def code or event-loop hangs.
---

# Python Asyncio & Concurrency Engineering (3.11+)

Build leak-free, bounded, cancellation-safe `asyncio` applications on **Python
3.11+**. Read [`../../../GUARDRAILS.md`](../../../GUARDRAILS.md) first.

**Boundaries:** Distributed task queues and workers live in
[python-background-jobs](../python-background-jobs/SKILL.md); free-threaded
no-GIL CPython in
[python-free-threaded-concurrency](../python-free-threaded-concurrency/SKILL.md);
async pytest synchronization in
[python-pytest-and-tdd](../../04-testing/python-pytest-and-tdd/SKILL.md).

## 1. Event-Loop Hygiene: Sync vs Async & Blocking Boundaries

- Use `asyncio` for high-concurrency network or socket I/O (HTTP services,
  webhooks, async DB drivers, websockets). Keep sequential scripts and
  CPU-heavy utilities synchronous.
- **Keep the event loop non-blocking:**
  - Replace blocking network/DB libraries (`requests`, synchronous drivers)
    with native async clients (`httpx.AsyncClient`, `asyncpg`, `psycopg` async).
  - Offload unavoidable blocking I/O (sync SDKs, heavy disk reads) with
    `await asyncio.to_thread(fn, *args)`.
  - Offload **pure-Python CPU-bound work** under the GIL to a
    `concurrent.futures.ProcessPoolExecutor` via
    `await asyncio.get_running_loop().run_in_executor(pool, fn, arg)` —
    `asyncio.to_thread()` runs on threads that still contend on the GIL (unless
    running on free-threaded `3.14t`; see
    [python-free-threaded-concurrency](../python-free-threaded-concurrency/SKILL.md)).

## 2. Structured Concurrency & Bounded Resource Control

- **Use `asyncio.TaskGroup` (Python 3.11+):** Prefer structured task scopes over
  untracked `asyncio.create_task()` calls or unbounded `asyncio.gather(*coros)`.
  A `TaskGroup` awaits all child tasks on exit and cancels siblings immediately
  if any task fails.
- **Keep strong references to detached tasks:** Per the official Python
  `asyncio.create_task` documentation, the event loop holds only weak
  references to tasks; if detached background work is truly needed outside a
  `TaskGroup`, store tasks in a `set[asyncio.Task[Any]]` and attach
  `task.add_done_callback(tasks.discard)`.
- **Enforce explicit concurrency bounds:** Cap outbound fan-out with
  `asyncio.Semaphore(limit)` or backpressured `asyncio.Queue(maxsize=N)` so
  traffic spikes cannot exhaust file descriptors, memory, or downstream rate
  limits (OWASP API4:2023 / ASVS V15).

```python
import asyncio
from collections.abc import Sequence
import httpx


async def check_endpoints(
    urls: Sequence[str], *, concurrency_limit: int = 8, timeout_s: float = 5.0
) -> dict[str, int]:
    gate = asyncio.Semaphore(concurrency_limit)
    statuses: dict[str, int] = {}

    async def _probe(client: httpx.AsyncClient, url: str) -> None:
        async with gate:
            async with asyncio.timeout(timeout_s):
                # Fail-fast inside TaskGroup; catch (httpx.HTTPError, TimeoutError)
                # per URL instead if partial results are required.
                resp = await client.get(url)
                statuses[url] = resp.status_code

    async with httpx.AsyncClient(
        timeout=httpx.Timeout(timeout_s, connect=2.0),
        follow_redirects=False,
        trust_env=False,
    ) as client:
        async with asyncio.TaskGroup() as group:
            for url in urls:
                group.create_task(_probe(client, url))

    return statuses
```

## 3. Timeouts, Cancellation & Async Resource Cleanup

- **Structured timeouts (Python 3.11+):** Wrap multi-step awaits in
  `async with asyncio.timeout(seconds):` and catch builtin `TimeoutError`
  (in 3.11+, `asyncio.TimeoutError` is an alias for `TimeoutError`; always use
  `asyncio.get_running_loop()` — `asyncio.get_event_loop()` raises `RuntimeError`
  when no loop is running starting in Python 3.14).
- **Propagate `CancelledError`:** Since Python 3.8, `asyncio.CancelledError`
  subclasses `BaseException` rather than `Exception`. Never suppress it inside
  a bare `except:` or `except BaseException:` handler; if async cleanup is
  needed on cancellation, run bounded cleanup and re-raise `CancelledError`.
- **Finalize async generators & dynamic stacks:** Close resource-holding async
  generators deterministically via `async with contextlib.aclosing(gen):`, and
  manage dynamic async context managers with `contextlib.AsyncExitStack`.

## References

- [Asyncio 3.11+ Structured Concurrency, Timeouts & Cancellation](references/asyncio-patterns-311.md)
- [Async Resource Lifecycles, Generators & Queues](references/async-resources-and-streams.md)

---
_Provenance: Consolidated from `agent-skills-standard/python-async-runtime` (MIT), `software-engineering-skills/python-async-patterns` & `python-resource-management` (MIT), and official Python 3.11+ `asyncio` & `contextlib` documentation (`TaskGroup`, `asyncio.timeout`, `asyncio.to_thread`, `create_task`, `CancelledError`, `aclosing`, `AsyncExitStack`). See [SOURCES.md](../../../SOURCES.md)._
