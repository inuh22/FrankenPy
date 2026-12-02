---
name: fastapi-expert
description: >-
  Production FastAPI and Starlette ASGI web development: def vs async def
  execution model, @asynccontextmanager lifespan with app.state shared clients
  and pools, Annotated[T, Depends(...)] dependency injection and yield cleanup,
  BackgroundTasks session isolation, Starlette LIFO middleware ordering
  (CORSMiddleware, TrustedHostMiddleware, pure ASGI vs BaseHTTPMiddleware),
  PATCH model_dump(exclude_unset=True), streaming UploadFile and SSE, and
  TestClient / httpx.AsyncClient(ASGITransport) testing. Use when building,
  structuring, securing, or testing FastAPI or Starlette APIs and ASGI
  services. Not for Django or Django REST Framework (use django-expert).
---

# FastAPI & Starlette ASGI Expert

Build fast, secure-by-default **FastAPI** and **Starlette** ASGI web services
with clean dependency lifetimes, non-blocking I/O, and predictable middleware
execution. Read [`../../../GUARDRAILS.md`](../../../GUARDRAILS.md) first.

**Boundaries:** Django / DRF applications belong in
[django-expert](../django-expert/SKILL.md). REST resource
conventions, OpenAPI evolution, and RFC 9457 error envelopes live in
[python-api-design](../python-api-design/SKILL.md); SSRF, CORS, rate limiting,
and security headers in
[python-api-security](../../08-security/python-api-security/SKILL.md);
AuthN/sessions/JWT/CSRF in
[python-auth-and-access-control](../../08-security/python-auth-and-access-control/SKILL.md);
SQLAlchemy async pools and migrations in
[python-database-engineering](../../06-performance-and-data/python-database-engineering/SKILL.md);
general `asyncio` primitives in
[python-async-concurrency](../../03-async/python-async-concurrency/SKILL.md);
and pytest fixtures in
[python-pytest-and-tdd](../../04-testing/python-pytest-and-tdd/SKILL.md).

## 1. Execution Model: `def` vs. `async def`

FastAPI runs `async def` endpoints directly on the **main asyncio event loop**
and dispatches plain `def` endpoints (and plain `def` dependencies) to
**AnyIO's worker thread pool** (default 40 threads):

- **Use `async def`** when every I/O call inside the route is natively async
  (`AsyncSession`, `httpx.AsyncClient`, `redis.asyncio`). Never call blocking
  SDKs (`requests`, sync `psycopg`/`sqlalchemy`, `time.sleep`, heavy CPU)
  directly in `async def` — it stalls every concurrent request on that worker.
- **Use plain `def`** when using synchronous libraries (sync SQLAlchemy,
  `psycopg`, boto3). It is simpler and avoids blocking the event loop, up to
  the threadpool limit.
- **CPU-bound work** (PDF rendering, image transcoding, password hashing)
  belongs in `anyio.to_thread.run_sync(...)` or a background worker queue.

## 2. Lifespan & Shared `app.state` Resources

Never use deprecated `@app.on_event("startup")` / `@app.on_event("shutdown")`.
Initialize shared engines, Redis pools, and `httpx.AsyncClient` inside an
`@asynccontextmanager` `lifespan` handler so startup fails fast and shutdown
closes connections cleanly:

```python
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Annotated

import httpx
from fastapi import APIRouter, Depends, FastAPI, Request


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    app.state.http = httpx.AsyncClient(
        timeout=httpx.Timeout(10.0, connect=3.0),
        follow_redirects=False,
        trust_env=False,
    )
    try:
        yield
    finally:
        await app.state.http.aclose()


def get_http_client(request: Request) -> httpx.AsyncClient:
    return request.app.state.http


HttpClient = Annotated[httpx.AsyncClient, Depends(get_http_client)]

app = FastAPI(lifespan=lifespan)
router = APIRouter(prefix="/api/v1/health", tags=["health"])


@router.get("/live")
async def liveness() -> dict[str, str]:
    return {"status": "ok"}


app.include_router(router)
```

## 3. Dependencies, `yield` Cleanup & `BackgroundTasks`

- **Prefer `Annotated[T, Depends(...)]`** type aliases (satisfies Ruff `B008`
  and keeps route signatures reusable across routers).
- **Default-deny routers:** Attach `dependencies=[Depends(require_auth)]` on
  `APIRouter(...)` and opt public routes in explicitly. FastAPI caches each
  dependency result per request (`use_cache=True` by default), so injecting
  `Principal = Annotated[User, Depends(require_auth)]` in both the router and
  the endpoint only runs authentication once.
- **`BackgroundTasks` closed-session trap:** Request `yield` dependencies run
  their `finally:` cleanup (closing the DB session) **before** or independently
  of background task execution. **Never pass a request-scoped DB `Session` or
  `AsyncSession` into `BackgroundTasks.add_task(...)`.** Pass scalar IDs
  (`order_id`) and open a fresh session inside the background task.

## 4. Middleware Ordering & Pure ASGI vs. `BaseHTTPMiddleware`

- **Starlette executes middleware LIFO:** The **last** `app.add_middleware(...)`
  call wraps the **outermost** layer (first to see the request, last to see the
  response). Register `TrustedHostMiddleware` and `CORSMiddleware` last so
  host validation and CORS headers apply even on error responses.
- **Prefer pure ASGI middleware** over `BaseHTTPMiddleware` for production
  logging, body-size enforcement, and security headers — `BaseHTTPMiddleware`
  buffers streaming/SSE responses and can swallow or complicate `ContextVar`
  and exception propagation.
- **Bound request payloads and uploads:** Enforce a pure-ASGI body-size cap
  (checking both `Content-Length` and streamed bytes) and read `UploadFile` in
  fixed chunks — never `await file.read()` unbounded into RAM.

## 5. Partial Updates (`PATCH`), Streaming & Testing

- **Explicit `PATCH` semantics:** Call `payload.model_dump(exclude_unset=True)`
  on a dedicated `PatchModel` with `extra="forbid"` so omitted fields stay
  untouched while explicit `None` clears nullable columns.
- **Test with lifespan active:** Always use `with TestClient(app) as client:`
  (sync) or `httpx.AsyncClient(transport=ASGITransport(app=app), base_url="http://test")`
  with lifespan management (async). Always clear `app.dependency_overrides` in
  a `try/finally` block or pytest fixture teardown to prevent cross-test leaks.

## References

- [Lifespan, Dependencies, BackgroundTasks & Pure ASGI Middleware](references/lifespan-dependencies-and-middleware.md)
- [Async SQLAlchemy, PATCH Semantics, Streaming Uploads, SSE & Testing](references/async-sqlalchemy-uploads-and-testing.md)

---
_Provenance: Original FrankenPy contribution (MIT; Copyright (c) 2026 Juni (inuh22)). See [SOURCES.md](../../../SOURCES.md)._
