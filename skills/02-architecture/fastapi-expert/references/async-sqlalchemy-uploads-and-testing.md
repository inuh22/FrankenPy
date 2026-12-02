# FastAPI `PATCH` Semantics, Streaming Uploads, SSE, and Testing

## 1. Safe Partial Updates (`PATCH`) with `model_dump(exclude_unset=True)`

Distinguish "client omitted field" from "client explicitly set field to `null`"
by reading `model_dump(exclude_unset=True)` on a strict (`extra="forbid"`)
request schema and applying only explicitly allowlisted mutable columns:

```python
from typing import Any

from pydantic import BaseModel, ConfigDict, Field


class OrderPatchRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    shipping_note: str | None = Field(default=None, max_length=500)
    priority: int | None = Field(default=None, ge=1, le=5)


_ALLOWED_ORDER_PATCH_FIELDS = frozenset({"shipping_note", "priority"})


def apply_order_patch(target: dict[str, Any], payload: OrderPatchRequest) -> dict[str, Any]:
    """Return a copy of target updated ONLY with fields explicitly sent by the client."""
    updates = payload.model_dump(exclude_unset=True)
    updated = dict(target)
    for field_name, value in updates.items():
        if field_name not in _ALLOWED_ORDER_PATCH_FIELDS:
            raise ValueError(f"Immutable field cannot be patched: {field_name}")
        updated[field_name] = value
    return updated
```

## 2. Streaming `UploadFile` with Strict Byte Caps

Never call `await file.read()` without a chunk size — a single malicious upload
can OOM the worker before validation runs. Stream in fixed chunks (e.g., 64 KiB)
to a temporary file or object-storage multipart stream, aborting immediately on
overflow:

```python
from fastapi import HTTPException, UploadFile, status

MAX_UPLOAD_BYTES = 10 * 1024 * 1024  # 10 MiB
CHUNK_SIZE = 64 * 1024  # 64 KiB


async def read_upload_bounded(upload: UploadFile, max_bytes: int = MAX_UPLOAD_BYTES) -> bytes:
    """Read an UploadFile in fixed chunks while enforcing an upper byte cap."""
    chunks: list[bytes] = []
    total = 0
    while True:
        chunk = await upload.read(CHUNK_SIZE)
        if not chunk:
            break
        total += len(chunk)
        if total > max_bytes:
            raise HTTPException(
                status_code=status.HTTP_413_CONTENT_TOO_LARGE,
                detail="Uploaded file exceeds maximum allowed size.",
            )
        chunks.append(chunk)
    return b"".join(chunks)
```

For large files (> 10 MiB), stream directly to a `SpooledTemporaryFile` or issue
short-lived S3/R2/GCS presigned upload URLs (see `python-secure-coding`).

## 3. Streaming Responses & Server-Sent Events (SSE)

Check `await request.is_disconnected()` inside async generators so disconnected
clients release DB cursors and upstream streams promptly, and avoid
`BaseHTTPMiddleware` on routes serving SSE:

```python
import asyncio
import json
from collections.abc import AsyncIterator

from fastapi import APIRouter, Request
from fastapi.responses import StreamingResponse

router = APIRouter()


@router.get("/api/v1/events")
async def stream_events(request: Request) -> StreamingResponse:
    async def event_generator() -> AsyncIterator[str]:
        seq = 0
        while not await request.is_disconnected():
            seq += 1
            payload = json.dumps({"seq": seq})
            yield f"id: {seq}\ndata: {payload}\n\n"
            await asyncio.sleep(1.0)

    return StreamingResponse(
        event_generator(),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )
```

## 4. Testing FastAPI: `TestClient`, `ASGITransport`, and `dependency_overrides`

- **Sync tests:** Wrap `TestClient(app)` in a `with` block so `lifespan` startup
  and shutdown actually run.
- **Async tests:** Use `httpx.AsyncClient(transport=ASGITransport(app=app), base_url="http://test")`
  (Note: `ASGITransport` alone does not trigger lifespan events — run
  `async with app.router.lifespan_context(app):` or `asgi-lifespan` when tests
  rely on `app.state`).
- **Always reset overrides in `finally:`** so auth/DB test doubles never bleed
  into subsequent tests:

```python
from collections.abc import AsyncIterator, Iterator

import httpx
import pytest
from fastapi.testclient import TestClient


@pytest.fixture
def client() -> Iterator[TestClient]:
    app.dependency_overrides[get_db] = override_get_db
    try:
        with TestClient(app) as test_client:
            yield test_client
    finally:
        app.dependency_overrides.clear()


@pytest.fixture
async def async_client() -> AsyncIterator[httpx.AsyncClient]:
    app.dependency_overrides[get_db] = override_get_db
    try:
        async with app.router.lifespan_context(app):
            transport = httpx.ASGITransport(app=app)
            async with httpx.AsyncClient(transport=transport, base_url="http://test") as ac:
                yield ac
    finally:
        app.dependency_overrides.clear()
```
