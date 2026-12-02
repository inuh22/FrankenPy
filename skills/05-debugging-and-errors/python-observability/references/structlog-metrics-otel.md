# `structlog`, Prometheus Metrics, and OpenTelemetry Integration

## Request Correlation Middleware Pattern

Bind correlation context at request entry and clear it immediately so pooled async tasks never bleed context across requests:

```python
import re
import uuid
import structlog


_SAFE_REQUEST_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")


async def bind_request_context(request, call_next):
    structlog.contextvars.clear_contextvars()
    raw_request_id = request.headers.get("X-Request-ID") or ""
    # Reject control characters (including CR/LF) and unbounded header values
    safe_req_id = (
        raw_request_id
        if _SAFE_REQUEST_ID_RE.fullmatch(raw_request_id)
        else str(uuid.uuid4())
    )
    structlog.contextvars.bind_contextvars(
        request_id=safe_req_id,
        method=request.method,
    )
    try:
        response = await call_next(request)
        # Starlette/FastAPI populates scope["route"] during call_next (after routing).
        route_obj = request.scope.get("route")
        route_template = getattr(route_obj, "path", "unmatched")
        structlog.contextvars.bind_contextvars(route=route_template)
        structlog.get_logger().info(
            "http_request_completed",
            status_code=response.status_code,
        )
        response.headers["X-Request-ID"] = safe_req_id
        return response
    finally:
        structlog.contextvars.clear_contextvars()
```

> **Routing timing note:** In Starlette/FastAPI HTTP middleware, `request.scope.get("route")` is `None` before `await call_next(request)` because routing happens inside `call_next`. Read `scope["route"]` **after** `call_next` for completion logs and RED metrics; if handler-time logs need the matched route template *before* endpoint execution, bind `route=self.path` inside a custom `APIRoute` subclass (`get_route_handler`) or FastAPI dependency.

### Pure ASGI Variant (No `BaseHTTPMiddleware` Streaming Overhead)

For SSE/streaming routes or high-throughput ASGI services, prefer a pure ASGI
wrapper that reads `scope.get("route")` **after** `await self.app(...)`:

```python
import re
import uuid
from collections.abc import Awaitable, Callable
from typing import Any
import structlog

_SAFE_REQ_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")


class RequestContextMiddleware:
    def __init__(self, app: Callable[[dict[str, Any], Any, Any], Awaitable[None]]) -> None:
        self.app = app

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        structlog.contextvars.clear_contextvars()
        raw_id = next(
            (v.decode("latin1") for k, v in scope.get("headers", ()) if k.lower() == b"x-request-id"),
            "",
        )
        safe_id = raw_id if _SAFE_REQ_ID_RE.fullmatch(raw_id) else str(uuid.uuid4())
        status_code = 500
        structlog.contextvars.bind_contextvars(request_id=safe_id, method=scope.get("method", ""))

        async def send_wrapper(message: dict[str, Any]) -> None:
            nonlocal status_code
            if message["type"] == "http.response.start":
                status_code = int(message["status"])
                headers = list(message.get("headers", ()))
                headers.append((b"x-request-id", safe_id.encode("ascii")))
                message = {**message, "headers": headers}
            await send(message)

        try:
            await self.app(scope, receive, send_wrapper)
            route_obj = scope.get("route")
            route_template = getattr(route_obj, "path", "unmatched")
            structlog.contextvars.bind_contextvars(route=route_template)
            structlog.get_logger().info("http_request_completed", status_code=status_code)
        finally:
            structlog.contextvars.clear_contextvars()
```

For `structlog.stdlib.ProcessorFormatter` stdlib/uvicorn/django interception,
see [audit-events-and-redaction.md](../../../08-security/python-security-logging-and-errors/references/audit-events-and-redaction.md).

## Error Tracking with PII Scrubbing (Tier 1)

```python
import sentry_sdk

sentry_sdk.init(
    dsn=settings.sentry_dsn.get_secret_value(),
    send_default_pii=False,  # Never auto-attach user emails, cookies, or auth headers
    traces_sample_rate=0.05,
)
```

## Prometheus RED Metrics & Multi-Worker Caveat (Tier 2)

- `http_requests_total{method, route, status_class}` (Counter — use parameterized route `/api/v1/orders/{order_id}`, NEVER raw URLs with UUIDs!)
- `http_request_duration_seconds{method, route}` (Histogram with SLO-aligned buckets)
- `db_pool_connections_in_use{pool}` (Gauge for saturation)
- **Multi-worker Gunicorn/Uvicorn (`PROMETHEUS_MULTIPROC_DIR`):** Standard in-process `prometheus_client` metrics only reflect whichever worker handled `/metrics`. Under multi-worker servers, export `PROMETHEUS_MULTIPROC_DIR` pointing to a tmpfs directory cleaned on master boot and serve `MultiProcessCollector` (or export via OTel collector).

## OpenTelemetry Tracing Best Practices (Tier 3)

- Configure `TracerProvider` + `BatchSpanProcessor` + OTLP exporter at application startup (not import time).
- Add `trace_id` and `span_id` from `opentelemetry.trace.get_current_span()` inside a `structlog` processor so logs link directly to distributed traces.
- Sample high-volume health checks (`/healthz`, `/readyz`) out of trace exporters to control cost and noise.
- Never attach secrets, bearer headers, cookies, or unredacted PII to span attributes or span events.
