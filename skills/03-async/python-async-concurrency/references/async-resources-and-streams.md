# Async Resource Lifecycles, Generators, and Bounded Queues

## Deterministic Async Generator Finalization (`contextlib.aclosing`)

When a consumer exits an `async for` loop early (via `break` or an exception), an async generator's `finally:` block is deferred until garbage collection — potentially after the event loop has already shut down. Wrap resource-holding async generators with `contextlib.aclosing()` (Python 3.10+):

```python
from collections.abc import AsyncIterator
from contextlib import aclosing


async def iter_audit_rows(client) -> AsyncIterator[dict[str, object]]:
    cursor = await client.open_cursor()
    try:
        async for row in cursor:
            yield row
    finally:
        await cursor.close()


async def read_batch(client, *, max_rows: int) -> list[dict[str, object]]:
    batch: list[dict[str, object]] = []
    async with aclosing(iter_audit_rows(client)) as rows:
        async for row in rows:
            batch.append(row)
            if len(batch) >= max_rows:
                break
    return batch
```

## Dynamic Async Lifecycles (`AsyncExitStack` & `typing.Self`)

Use `contextlib.AsyncExitStack` when acquiring a dynamic number of async clients or pools, annotating `__aenter__` with Python 3.11+ `typing.Self`:

```python
from contextlib import AsyncExitStack
from types import TracebackType
from typing import Self


class AdapterLifecycle:
    def __init__(self) -> None:
        self._stack = AsyncExitStack()

    async def __aenter__(self) -> Self:
        await self._stack.__aenter__()
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> bool | None:
        return await self._stack.__aexit__(exc_type, exc, tb)
```

## Backpressured Producer-Consumer Queues

Always pass an explicit `maxsize > 0` to `asyncio.Queue(maxsize=N)` so slow consumers exert backpressure instead of buffering unbounded items in memory. Coordinate clean worker shutdown with explicit sentinels (Python 3.11–3.12), task cancellation plus `await queue.join()`, or `queue.shutdown()` / `asyncio.QueueShutDown` on **Python 3.13+**.

---
_Sources: Official Python `contextlib` & `asyncio` documentation (`aclosing`, `AsyncExitStack`, `Queue`) and `software-engineering-skills/python-resource-management` & `python-async-patterns` (MIT)._
