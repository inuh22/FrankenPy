# Asyncio 3.11+ Structured Concurrency, Timeouts, and Cancellation

## `asyncio.TaskGroup` & `except*` (`ExceptionGroup`)

In Python 3.11+, `asyncio.TaskGroup` coordinates child task lifecycles so unhandled errors cancel sibling tasks and surface as an `ExceptionGroup`:

```python
import asyncio
from collections.abc import Iterable


async def dispatch_jobs(job_ids: Iterable[str]) -> None:
    try:
        async with asyncio.TaskGroup() as group:
            for job_id in job_ids:
                group.create_task(run_job(job_id))
    except* ValueError as exc_group:
        raise RuntimeError(f"Rejected {len(exc_group.exceptions)} invalid job(s)") from exc_group
```

## Composable Deadlines (`asyncio.timeout`)

Always bound every outbound socket, HTTP call, lock wait, and queue operation with an explicit deadline. Python 3.11+ `async with asyncio.timeout(seconds):` applies cleanly across multiple sequential awaits and raises builtin `TimeoutError`.

## Cancellation Propagation Rules

1. Never use bare `except:` or catch-and-swallow `BaseException`.
2. When releasing locks or rolling back state on cancellation, guard the cleanup with a short bounded deadline (and shield only the tracked cleanup task if a second outer cancellation could otherwise interrupt lease release), cancel AND await the cancelled cleanup task on timeout so no orphan task warning leaks, and immediately re-raise `CancelledError`:
   ```python
   import asyncio
   import contextlib

   try:
       await execute_step()
   except asyncio.CancelledError:
       cleanup = asyncio.create_task(release_lease())
       try:
           async with asyncio.timeout(2.0):
               await asyncio.shield(cleanup)
       except TimeoutError:
           cleanup.cancel()
           with contextlib.suppress(asyncio.CancelledError):
               await cleanup
       raise
   ```
3. Avoid unawaited `asyncio.shield()` calls — always retain a reference to the wrapped task and cancel or await it within a bounded shutdown timeout.

## Blocking Workload Offloading Matrix

| Workload Type | Recommended Async Strategy | Avoid |
|---|---|---|
| Async-capable network/DB client | `httpx.AsyncClient`, `asyncpg`, `psycopg` async | Calling synchronous `requests` inside `async def` |
| Blocking I/O (sync SDK, filesystem) | `await asyncio.to_thread(fn, ...)` | Running blocking I/O inline on the event loop |
| CPU-bound pure Python (GIL build) | `ProcessPoolExecutor` + `loop.run_in_executor` | `asyncio.to_thread()` (still serialized by GIL) |
| Native C/Rust extension releasing GIL | `await asyncio.to_thread(fn, ...)` | Running long native compute inline on the loop |

---
_Sources: Official Python 3.11+ `asyncio` documentation, `agent-skills-standard/python-async-runtime` (MIT), and `software-engineering-skills/python-async-patterns` (MIT)._
