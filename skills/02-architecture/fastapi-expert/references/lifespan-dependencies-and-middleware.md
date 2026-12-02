# FastAPI Lifespan, Dependencies, `BackgroundTasks`, and Pure ASGI Middleware

## 1. Shared Resources in `lifespan` + `Annotated` `yield` Dependencies

Create engines, session factories, and HTTP clients once in `lifespan` and expose
per-request sessions via `yield` dependencies:

```python
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Annotated

from fastapi import Depends, FastAPI, Request
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    engine = create_async_engine(
        "postgresql+asyncpg://app@db.internal:5432/appdb",
        pool_size=10,
        max_overflow=5,
        pool_pre_ping=True,
    )
    app.state.engine = engine
    app.state.session_factory = async_sessionmaker(engine, expire_on_commit=False)
    try:
        yield
    finally:
        await engine.dispose()


async def get_db(request: Request) -> AsyncIterator[AsyncSession]:
    async with request.app.state.session_factory() as session:
        try:
            yield session
            await session.commit()
        except Exception:
            await session.rollback()
            raise


DbSession = Annotated[AsyncSession, Depends(get_db)]
```

## 2. Avoiding the `BackgroundTasks` Closed-Session Trap

A `yield` dependency tears down the request's `AsyncSession` when the response
completes. Always pass scalar identifiers into `BackgroundTasks` and open a fresh
session from `session_factory` inside the task:

```python
from uuid import UUID

from fastapi import BackgroundTasks, Request
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker


async def send_order_receipt(
    order_id: UUID,
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    async with session_factory() as session:
        order = await session.get(Order, order_id)
        if order is None:
            return
        await dispatch_receipt_email(order.customer_email, order.id)


# Inside a route handler:
# background_tasks.add_task(
#     send_order_receipt,
#     order.id,
#     request.app.state.session_factory,
# )
```

> Use `BackgroundTasks` only for best-effort, non-critical post-response work
> (e.g., metrics or cache warmups). For durable work that must survive process
> restarts (billing, webhooks, emails), enqueue to a persistent worker queue
> after DB commit (see `python-background-jobs`).

## 3. Starlette LIFO Middleware Order (`CORSMiddleware` & `TrustedHostMiddleware`)

`app.add_middleware(...)` wraps the application from inside out — the **last**
registered middleware runs **first** on incoming requests and **last** on
outgoing responses:

```python
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from starlette.middleware.trustedhost import TrustedHostMiddleware

app = FastAPI()

# Innermost: runs after host validation and CORS preflight handling.
app.add_middleware(MaxBodySizeMiddleware, max_body_bytes=2 * 1024 * 1024)

# Middle: handles OPTIONS preflight and attaches CORS headers even on 4xx/5xx from inner layers.
app.add_middleware(
    CORSMiddleware,
    allow_origins=["https://app.example.com"],
    allow_credentials=True,
    allow_methods=["GET", "POST", "PATCH", "DELETE"],
    allow_headers=["Authorization", "Content-Type", "X-CSRF-Token"],
)

# Outermost: rejects spoofed Host headers before any route or CORS logic runs.
app.add_middleware(
    TrustedHostMiddleware,
    allowed_hosts=["api.example.com", "localhost"],
)
```

## 4. Pure ASGI `MaxBodySizeMiddleware` (No `BaseHTTPMiddleware` Buffering)

Unlike `BaseHTTPMiddleware`, a pure ASGI middleware streams request chunks
incrementally, never buffers SSE/streaming responses, and enforces the byte limit
against **both** `Content-Length` headers and chunked transfer bodies:

```python
from collections.abc import Awaitable, Callable
from typing import Any

Scope = dict[str, Any]
Message = dict[str, Any]
Receive = Callable[[], Awaitable[Message]]
Send = Callable[[Message], Awaitable[None]]
ASGIApp = Callable[[Scope, Receive, Send], Awaitable[None]]


class BodyTooLargeError(Exception):
    """Raised internally when a streamed request body exceeds max_body_bytes."""


class MaxBodySizeMiddleware:
    """Pure ASGI request body limit (enforces Content-Length AND streamed bytes)."""

    def __init__(self, app: ASGIApp, max_body_bytes: int = 1_048_576) -> None:
        if max_body_bytes <= 0:
            raise ValueError("max_body_bytes must be positive")
        self.app = app
        self.max_body_bytes = max_body_bytes

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        # Fast-reject when an honest Content-Length exceeds the cap.
        for raw_name, raw_value in scope.get("headers", ()):
            if raw_name.lower() == b"content-length":
                try:
                    declared = int(raw_value.decode("ascii"))
                except (UnicodeDecodeError, ValueError):
                    await self._send_error(send, 400, b'{"detail":"Invalid Content-Length"}')
                    return
                if declared < 0:
                    await self._send_error(send, 400, b'{"detail":"Invalid Content-Length"}')
                    return
                if declared > self.max_body_bytes:
                    await self._send_error(send, 413, b'{"detail":"Payload Too Large"}')
                    return

        received = 0
        response_started = False

        async def bounded_receive() -> Message:
            nonlocal received
            message = await receive()
            if message.get("type") == "http.request":
                chunk = message.get("body", b"")
                received += len(chunk)
                if received > self.max_body_bytes:
                    raise BodyTooLargeError
            return message

        async def tracking_send(message: Message) -> None:
            nonlocal response_started
            if message.get("type") == "http.response.start":
                response_started = True
            await send(message)

        try:
            await self.app(scope, bounded_receive, tracking_send)
        except BodyTooLargeError:
            if not response_started:
                await self._send_error(send, 413, b'{"detail":"Payload Too Large"}')
            else:
                raise

    @staticmethod
    async def _send_error(send: Send, status: int, body: bytes) -> None:
        await send(
            {
                "type": "http.response.start",
                "status": status,
                "headers": [
                    (b"content-type", b"application/json"),
                    (b"content-length", str(len(body)).encode("ascii")),
                ],
            }
        )
        await send({"type": "http.response.body", "body": body, "more_body": False})
```

> **Interaction with `@app.exception_handler(Exception)`:** In Starlette/FastAPI,
> `ExceptionMiddleware` runs *inside* user middleware, so a catch-all
> `@app.exception_handler(Exception)` will intercept `BodyTooLargeError` raised
> during route body reading and turn it into a `500` unless you also register
> `@app.exception_handler(BodyTooLargeError)` returning `413 Payload Too Large`
> (see `python-security-logging-and-errors/references/fail-closed-rfc9457.md`).
